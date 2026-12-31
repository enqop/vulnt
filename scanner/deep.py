"""Finds leaked passwords and keys with DeepSecrets, in the latest version of each repo. It goes by the names of variables, so it finds
short passwords that Gitleaks has no pattern for. It doesn't read the history: Gitleaks does that."""
import collections, json, math, os, re, subprocess, sys, tempfile
from .repos import PLAIN, blame, git

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = f"{ROOT}/.venv-keys"  # it needs its own versions of many packages, so it lives in its own folder

def install(say, home=HOME, wanted=f"{ROOT}/requirements-keys.txt"):
    """Installs the version that Vulnt was tested with, once."""
    done = f"{home}/installed.txt"
    want = open(wanted).read()
    if os.path.exists(done) and open(done).read() == want and subprocess.run([f"{home}/bin/python", "-c", ""], capture_output=True).returncode == 0:
        return
    say("Installing DeepSecrets (only needed once)")
    for step in ([sys.executable, "-m", "venv", "--clear", home], [f"{home}/bin/python", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", wanted]):
        p = subprocess.run(step, capture_output=True, text=True)
        if p.returncode:
            sys.exit("DeepSecrets could not be installed, so nothing was scanned:\n" + (p.stderr or p.stdout).strip()[-500:])
    with open(done, "w") as f:
        f.write(want)

def run(folder):
    """What DeepSecrets says about a folder: [[file, line, column, last line, last column, how sure it is (0 to 10), what it is]]. Its report hides
    only half of each key, so only this user can open it, and it is deleted straight away."""
    with tempfile.TemporaryDirectory() as tmp:
        p = subprocess.run([f"{HOME}/bin/deepsecrets", "--target-dir", os.path.abspath(folder), "--outformat", "sarif", "--outfile", f"{tmp}/found.json", "--process-count", "1", "--ci"],
                           cwd=tmp, env=PLAIN, capture_output=True, text=True, timeout=1800)
        if p.returncode or not os.path.exists(f"{tmp}/found.json"):
            raise OSError((p.stderr or p.stdout).strip()[-300:])
        with open(f"{tmp}/found.json") as f:
            results = json.load(f)["runs"][0]["results"]
    found = []
    for x in results:
        at = x["locations"][0]["physicalLocation"]
        found.append([at["artifactLocation"]["uri"], *(at["region"][k] for k in ("startLine", "startColumn", "endLine", "endColumn")), x["properties"]["confidence"], x["message"]["text"].split("] ", 1)[-1]])
    return found

def random_bits(text):
    """How random a text is, in bits per character, as Gitleaks measures it."""
    return -sum(n / len(text) * math.log2(n / len(text)) for n in collections.Counter(text).values())

def matches(folder, files, kept):
    """What it found in these files, in the form that Gitleaks uses, with "Sure" added. A repo that didn't change isn't searched again:
    the places are kept in a file, but never the keys."""
    with open(f"{HOME}/installed.txt") as f:
        state = f"{f.read().strip()} {git(folder, 'rev-parse', 'HEAD').strip()}"
    try:
        with open(kept) as f:
            before = json.load(f)
        found = before["found"] if before["state"] == state else None
    except (OSError, ValueError, KeyError):
        found = None
    if found is None:
        found = run(folder)
        os.makedirs(os.path.dirname(kept), exist_ok=True)
        with open(kept, "w") as f:
            json.dump({"state": state, "found": found}, f)
    hits, texts, files = [], {}, set(files)
    for file, line, start, end, stop, sure, what in found:
        if file not in files:
            continue
        if file not in texts:
            with open(f"{folder}/{file}", "rb") as f:
                data = f.read()
            # sound, pictures and other files that aren't text, as Git tells them apart, only match by chance
            texts[file] = None if b"\0" in data[:8000] else data.decode(errors="replace").split("\n")
        if texts[file] is None:
            continue
        block = texts[file][line - 1:end]
        block[-1] = block[-1][:stop - 1]
        block[0] = block[0][start - 1:]
        if secret := "\n".join(block).strip():
            commit, date = blame(folder, file).get(line, ("", ""))
            hits.append({"RuleID": re.sub(r"[^a-z0-9]+", "-", re.sub(r"^.*? in code: ", "", what).lower()).strip("-"), "Secret": secret, "File": file, "StartLine": line, "EndLine": end,
                         "Commit": commit, "Date": date, "Entropy": random_bits(secret), "Sure": sure, "Says": what})
    return hits
