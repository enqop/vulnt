"""Finds leaked keys with Gitleaks, in every file and commit, and sorts them together with those from DeepSecrets. The keys themselves stay in memory and are never written."""
import base64, datetime, json, os, re, subprocess, tempfile, tomllib
from collections import defaultdict
from .repos import PLAIN, git

RUN = re.compile(r"[A-Za-z0-9+/=_\-\\.]{16,}")

def expiry(text):
    """The expiry date written inside a JWT, if the text holds one."""
    m = re.search(r"eyJ[\w-]+\.(eyJ[\w-]+)", text)
    try:
        return datetime.datetime.fromtimestamp(json.loads(base64.urlsafe_b64decode(m[1] + "=" * (-len(m[1]) % 4)))["exp"], datetime.timezone.utc).date().isoformat()
    except (TypeError, ValueError, KeyError, OverflowError, OSError):
        return ""

def secret_like(run):
    return len(run) >= 20 and bool(re.search(r"\d", run)) and bool(re.fullmatch(r"[0-9a-fA-F]+", run) or (re.search(r"[a-z]", run) and re.search(r"[A-Z]", run)))

DOTS = "••••••••"
QUOTED = re.compile(rf"""(["'`])(?:\\.|(?!\1).)*?{DOTS}(?:\\.|(?!\1|…$).)*(\1|…$)""")
BESIDE = re.compile(rf"""[^\s"'`=:]*{DOTS}(?:(?!…$)[^\s"'`])*""")

def whole(line):
    """Hides everything around the dots too: the rest of the quoted text, or what is attached to them. A scanner sometimes matches only a part of a password."""
    return BESIDE.sub(DOTS, QUOTED.sub(lambda m: m[1] + DOTS + m[2], line))

def without(line, passwords):
    """The line with these passwords hidden, also one that is cut off at the end of a long line."""
    hidden = line
    for p in sorted(passwords, key=len, reverse=True):
        hidden = hidden.replace(p, DOTS)
        if line.endswith("…") and (n := next((n for n in range(len(p) - 1, 3, -1) if hidden.endswith(p[:n] + "…")), 0)):
            hidden = hidden[:-n - 1] + DOTS + "…"
    return whole(hidden) if hidden != line else line

def shown(line, is_key=False, secret=""):
    """One line of code, with anything that looks like a secret hidden, and with this secret hidden however it looks."""
    line = without(line, {secret.strip(), *parts(secret)} - {""})
    line = RUN.sub(lambda m: DOTS if is_key or secret_like(m[0]) else m[0], line.strip())
    return line if len(line) <= 200 else line[:200] + "…"

def parts(secret):
    """The pieces of a key that would give it away: the whole key, or each line of a long one."""
    return {p for l in re.split(r"\n|\\n", secret) if len(p := l.strip()) >= 8 and not p.startswith("-----")}

def still_in(folder, token, files):
    """{file: [branches]} where the newest version of one of these files still holds this text."""
    refs = {r: r.removeprefix("refs/remotes/origin/") for r in git(folder, "for-each-ref", "--format=%(refname)", "refs/remotes/origin").split() if r != "refs/remotes/origin/HEAD"}
    found = defaultdict(list)
    if token and files and refs:
        # the key goes in through stdin, because other programs can read a command's arguments
        out = subprocess.run(["git", "--literal-pathspecs", "-C", folder, "grep", "-l", "-z", "-a", "-F", "-f", "-", *refs, "--", *files], input=token + "\n", capture_output=True, text=True, errors="replace").stdout
        for hit in filter(None, out.split("\0")):
            ref, _, f = hit.partition(":")
            found[f].append(refs[ref])
    return found

# All branches and tags, and also what someone typed while solving a merge conflict, which a plain log leaves out.
# Gitleaks takes the prefix of such a file for a part of its path. No path in Git can start with .git/, so that shows which ones to correct.
HISTORY = "--full-history --all --remerge-diff --dst-prefix=.git/"

def gitleaks(folder, config):
    """Every match. A repo can't hide its own keys: its ignore file and its gitleaks:allow comments don't count."""
    with tempfile.TemporaryDirectory() as tmp:  # only this user can open it, and it is deleted straight away
        out = f"{tmp}/found.json"
        subprocess.run(["gitleaks", "git", "--config", config, "--no-banner", "--exit-code", "0", "--log-level", "error", "--max-target-megabytes", "5", "--ignore-gitleaks-allow", "--log-opts", HISTORY,
                        "--report-format", "json", "--report-path", out, f"{os.path.abspath(folder)}/.git"], check=True, capture_output=True, timeout=1800, cwd=tmp, env=PLAIN)
        found = json.load(open(out)) or []
    for x in found:
        x["File"] = x["File"].removeprefix(".git/")
    return found

def rule_texts(config):
    """What each Gitleaks rule looks for, in its makers' words."""
    return {r["id"]: {"says": r.get("description", ""), "more": ""} for r in tomllib.load(open(config, "rb")).get("rules", [])}

HEX = re.compile(r"[0-9a-fA-F-]+")

def wider(config, out, choices):
    """Gitleaks' own rules, but with a lower bar for its broad key rule. It misses one in five keys of 32 characters in 0-9 and a-f, which look
    less random because they use only 16 different ones. key_matches drops the other matches that this lets in."""
    with open(out, "w") as f:
        f.write(f"[extend]\npath = {json.dumps(os.path.abspath(config))}\n\n[[rules]]\nid = \"generic-api-key\"\nentropy = {min(choices['random_enough'], choices['random_enough_hex'])}\n")
    return out

def counts_up(secret):
    """Whether hex text is mostly a row of numbers, such as 0a0b0c0d or 70717273, as test data often is."""
    found = [int(secret[i:i + 2], 16) for i in range(0, len(secret) - 1, 2)] if re.fullmatch(r"[0-9a-fA-F]+", secret) else []
    return len(found) > 7 and sum(b - a == 1 for a, b in zip(found, found[1:])) > len(found) * 0.6

def key_part(secret):
    """What would be the key in a match. In user:password that is the password, but some services take a key as the user name, with any word or nothing after it."""
    user, _, password = secret.rpartition(":")
    return user if len(password) < 2 or re.search(r"(?i)(?=[a-z]*\d+[a-z])[a-z\d]{12,}", user) else password

def placeholder(secret, choices, sure=False):
    """Whether a match holds the text of a placeholder, such as YOUR_API_KEY_HERE. When DeepSecrets is sure, numbers don't count: Summer1234567 can be a real password."""
    return any(not (sure and re.search(r"\d", m[0])) for m in re.finditer(choices.get("placeholder") or r"(?!)", secret, re.I))

def made_up(secret, choices):
    """Whether a match reads like a name or a placeholder, such as your-api-key-here or ed25519.PrivateKey, and not like a random key."""
    if placeholder(secret, choices) or counts_up(secret):
        return True
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", secret)
    return not re.search(r"\d", secret) and len(words) > 1 and sum(map(len, words)) / len(words) >= 4

def harmless(secret, file, text):
    """Whether the lines of a match show that it is no key: a checksum in CocoaPods' lock file, the version and build of a Conda package
    (2.6.0=pyhd8ed1ab_0), or a name that a database tool made up for a table ("3f2a…"."id" AS "3f2a…_id")."""
    it = re.escape(secret)
    return bool(re.search(r"(^|/)(Podfile|Manifest)\.lock$", file) and re.fullmatch(r"[0-9a-f]{40}", secret) and re.search(rf"(?m)^ *[^\s:]+: {it}", text)
                or re.fullmatch(r"\d+[a-z]?(\.\w+)*=[\w.]*_\d+", secret) or re.search(rf"""(["`]){it}\1\.\1\w+\1 AS """, text, re.I))

def lines_of(folder, hit):
    """The whole lines that a match is on. DeepSecrets counts them in the latest version."""
    return "\n".join(git(folder, "show", f"{'HEAD' if 'Sure' in hit else hit['Commit']}:{hit['File']}").split("\n")[hit["StartLine"] - 1:hit["EndLine"]])

def in_tests(file):
    """Whether a file is a test, an example or documentation, going by its path."""
    return bool(re.search(r"(^|[/._-])(tests?|specs?|__tests__|testdata|fixtures?|mocks?|examples?|samples?|demos?|docs?)([/._-]|$)", file, re.I))

def ordinary(secret):
    """Whether a password could also be a normal word or name, such as postgres. Those are hidden where they were found, and not in the whole report."""
    return len(secret) < 12 or not re.search(r"\d", secret)

def key_matches(folder, config, choices, more=()):
    """(rows, secrets). One row per key: the same key in several files is one row with several places. more: what DeepSecrets found."""
    broad, today = set(choices["broad_rules"]), datetime.date.today().isoformat()
    by_text = defaultdict(list)
    enough = lambda x: x["Entropy"] >= choices["random_enough_hex" if HEX.fullmatch(x["Secret"]) else "random_enough"]
    for x in gitleaks(folder, config):
        if x["RuleID"] == "generic-api-key" and not enough(x):
            continue
        by_text[x["Secret"]].append(x)
    exact = [s for s, xs in by_text.items() if any(x["RuleID"] not in broad for x in xs)]
    for s in list(by_text):  # a broad rule often matches the same key again, with a bit more or less around it
        if s not in exact and (same := next((e for e in exact if (s in e or e in s) and {x["File"] for x in by_text[s]} <= {x["File"] for x in by_text[e]}), None)):
            by_text[same] += by_text.pop(s)

    for x in more:  # what Gitleaks has too, with a bit more or less around it, is the same key
        s = x["Secret"]
        same = s if s in by_text else next((e for e in by_text if min(len(s), len(e)) >= 8 and (s in e or e in s) and x["File"] in {y["File"] for y in by_text[e]}), s)
        by_text[same].append(x)

    rows, secrets, unlikely = [], set(), {}
    for secret, hits in by_text.items():
        best = min(hits, key=lambda x: ("Sure" in x, x["RuleID"] in broad, x["Date"]))
        rule, deep = best["RuleID"], "Sure" in best
        random, places, tokens, ends = max(x["Entropy"] for x in hits if x["RuleID"] == rule), [], defaultdict(list), ""
        for f in sorted({x["File"] for x in hits}):
            first = min((x for x in hits if x["File"] == f), key=lambda x: ("Sure" in x, x["Date"], x["StartLine"]))  # the commit that brought it in
            if "Sure" in first:  # only DeepSecrets has it here, and it reads the latest version
                line = git(folder, "show", f"HEAD:{f}").split("\n")[first["StartLine"] - 1:first["StartLine"]]
                places.append({"file": f, "line": first["StartLine"], "latest": True, "code": line[0] if line else "", "commit": first["Commit"], "date": first["Date"], "branches": []})
                continue
            then = git(folder, "show", f"{first['Commit']}:{f}").splitlines()
            block = then[first["StartLine"] - 1:first["EndLine"]]
            token = max(parts(secret), key=len, default=secret)
            if token not in "\n".join(block):  # Gitleaks also reads encoded text, where the key isn't written as such
                token = max(RUN.findall("\n".join(block)), key=len, default="")
            now = git(folder, "show", f"HEAD:{f}").splitlines()
            here = next((n for n, l in enumerate(now, 1) if token and token in l), 0)
            one_line = here and first["StartLine"] == first["EndLine"]
            line = now[here - 1] if one_line else block[0] if block else ""
            ends = ends or expiry(secret) or expiry(line)
            places.append({"file": f, "line": here if one_line else first["StartLine"], "latest": bool(here), "code": line, "commit": first["Commit"], "date": first["Date"][:10], "branches": []})
            if not here:
                tokens[token].append(f)
        for token, files in tokens.items():  # not on the main branch, but another branch may still have it
            branches = still_in(folder, token, files)
            for p in places:
                if p["file"] in files:
                    p["branches"] = branches.get(p["file"], [])
        sure = max((x["Sure"] for x in hits if "Sure" in x), default=0) >= choices.get("sure_enough", 5)
        weak = placeholder(key_part(secret), choices, sure) or not sure and (deep or rule in broad and (random < choices["random_enough_hex" if HEX.fullmatch(secret) else "random_enough"] or made_up(secret, choices) or all(harmless(secret, x["File"], lines_of(folder, x)) for x in hits))) or bool(ends and ends < today)
        for p in places:
            p["code"] = shown(p["code"], not weak, secret)
        row = {"kind": "Unlikely key" if weak else "Key", "rule": rule, "tool": "DeepSecrets" if deep else "Gitleaks", "says": best.get("Says", ""), "random": round(random, 1), "expires": ends, "test": all(in_tests(p["file"]) for p in places), "places": places}
        if not weak:
            secrets |= parts(secret) if not (deep and ordinary(secret)) else set()
            rows.append(row)
        elif (same := unlikely.get((rule, places[0]["file"]))):  # unlikely ones are kept short: one row per rule and file
            known = {(p["file"], p["line"]) for p in same["places"]}
            same["places"] += [p for p in places if (p["file"], p["line"]) not in known]
            same["test"] = same["test"] and row["test"]
            same["random"] = max(same["random"], row["random"])
        else:
            unlikely[(rule, places[0]["file"])] = row
            rows.append(row)
    return rows, secrets
