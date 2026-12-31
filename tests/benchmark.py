"""Measures the risky code check on the OWASP Benchmark, with the rules and settings that a scan uses.
Run: .venv/bin/python tests/benchmark.py        Downloads about 250 MB into work/benchmark, and takes a few minutes."""
import collections, csv, os, re, sys, tomllib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from scanner import code, repos

SETS = {"BenchmarkJava": "expectedresults-1.2.csv", "BenchmarkPython": "expectedresults-0.1.csv"}
# A rule counts for a case when its CWE is the one that the case is about, or a close relative
NEAR = {22: {22, 23, 73}, 78: {78, 77, 88}, 89: {89, 915, 564}, 94: {94, 95, 96}, 327: {327, 326, 328}, 328: {327, 328, 916}, 330: {330, 338}, 611: {611, 776}, 614: {614, 1004}}

def main():
    home, work = f"{ROOT}/work/benchmark", f"{ROOT}/work"
    os.makedirs(home, exist_ok=True)
    code.install(print)
    for name in SETS:
        if not os.path.isdir(f"{home}/{name}") and repos.run("clone", "-q", "--depth", "1", f"https://github.com/OWASP-Benchmark/{name}", f"{home}/{name}").returncode:
            sys.exit(f"{name} could not be downloaded")
    choices = tomllib.load(open(f"{ROOT}/vulnt.toml", "rb"))["code"]
    semgrep_rules, _, python_rules = repos.fetch_rules(work, print)
    rules = code.choose_rules((semgrep_rules, python_rules), f"{home}/rules.yml", choices)
    cwe = {r["id"]: {int(n) for n in re.findall(r"CWE-(\d+)", str((r.get("metadata") or {}).get("cwe")))} for r in rules}
    for name, answers in SETS.items():
        code.own_ignores(home, name, repos.files_in(f"{home}/{name}"), choices["skip_folders"])
        spots, _ = code.semgrep_matches(home, [name], f"{home}/rules.yml", set(cwe), home, choices, print, lambda r, why: sys.exit(why))
        said = collections.defaultdict(set)
        for (_, rule), at in spots.items():
            for file, _ in at:
                if m := re.search(r"BenchmarkTest\d+", file):
                    said[m[0]] |= cwe.get(rule, set())
        count = collections.defaultdict(collections.Counter)
        for case, kind, real, number, *_ in csv.reader(l for l in open(f"{home}/{name}/{answers}") if not l.startswith("#")):
            hit = bool(said[case] & NEAR.get(int(number), {int(number)}))
            for k in (kind, "all"):
                count[k][real == "true", hit] += 1
        print(f"\n{name}\n  {'kind':<16}holes found   safe cases flagged")
        for kind, c in sorted(count.items(), key=lambda x: (x[0] == "all", x[0])):
            holes, safe = c[True, True] + c[True, False], c[False, True] + c[False, False]
            print(f"  {kind:<16}{c[True, True]:>4} of {holes:<5}  {c[False, True]:>4} of {safe}")

if __name__ == "__main__":
    main()
