# Vulnt

**Find out what's vulnerable in every GitHub repo you own, and which fixes are ready to merge.**

Vulnt is short for *vuln* + *n't*. One command scans all your repos for leaked keys, risky code and vulnerable packages. Then it checks which open updates fix them, and tells you what it could not check.

![A Vulnt report for three made-up repos. It lists a leaked key, three known vulnerabilities and two updates that are ready to merge.](docs/report.svg)

<p align="center"><sub>Made-up repos. <a href="docs/sample-report.log">Read the full sample report</a>.</sub></p>

## Quick start

You need a Mac or Linux. With [Homebrew](https://brew.sh):

```sh
brew install python git gh gitleaks osv-scanner
gh auth login

git clone https://github.com/enqop/vulnt
cd vulnt
./vulnt
```

There's nothing to configure: Vulnt finds your repos through your GitHub sign-in. The first run takes longer, because it downloads Opengrep (about 180 MB), installs zizmor and DeepSecrets into this folder and copies your repos.

<details>
<summary>Without Homebrew</summary>

Install Python 3.11 or newer, Git 2.38 or newer, the [GitHub CLI](https://cli.github.com), [Gitleaks](https://github.com/gitleaks/gitleaks#installing) 8.25 or newer and [OSV-Scanner](https://google.github.io/osv-scanner/installation/) 2. Vulnt downloads Opengrep with curl.

</details>

## Why use it

- **It says what it doesn't know.** If a lock file is broken, a package has no exact version or a repo can't be read, the report names it. "None found" is only about what was really checked.
- **It puts what matters first.** Vulnerabilities that attackers are already using come first, then what you ship before what you only use in development.
- **A repo can't hide its problems.** Ignore files and comments inside the repos you scan don't count. Only your own settings do.
- **It covers all your repos.** New ones are included on the next run, and so are the old ones you forgot about.
- **It shows the fix, not only the problem.** Vulnt merges each [Renovate](https://docs.renovatebot.com) and Dependabot pull request in a local copy and scans the result. You see how many vulnerabilities it fixes, and whether it's ready, blocked or waiting.
- **It explains where a vulnerable package comes from.** You see which package brings it in, and whether you only use it in development. For pnpm, you also see which workspaces have it.
- **It shows what changed.** Each report lists what's new or gone since the last scan.
- **Your code stays with you.** The scanners run on your computer. No code or package names are sent to a scanning service.

## What it checks

| Looks for | Where | With |
| --- | --- | --- |
| Leaked keys and passwords | All files and the full Git history, including what was typed while solving merge conflicts | [Gitleaks](https://github.com/gitleaks/gitleaks) |
| More passwords and keys, by the names of variables | The latest version of each repo | [DeepSecrets](https://github.com/ntoskernel/deepsecrets) |
| Risky code | The latest version of each repo | [Opengrep](https://github.com/opengrep/opengrep), the open fork of Semgrep, with Semgrep's [public security rules](https://github.com/semgrep/semgrep-rules), plus [EyalSec's](https://github.com/EyalSec/semgrep-rules) for Python web apps |
| Unsafe workflows | GitHub Actions files | [zizmor](https://docs.zizmor.sh) |
| Known vulnerabilities | Lock files and package lists | [OSV-Scanner](https://google.github.io/osv-scanner/) and [OSV.dev](https://osv.dev) |
| Which of those attackers use | The vulnerabilities found | [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| Updates and their fixes | Open pull requests | Renovate and Dependabot, in repos where they're on |

Vulnt has no rules of its own. Each scan downloads the newest Gitleaks, Semgrep and EyalSec rules and vulnerability lists. DeepSecrets brings its own rules, which change when Vulnt updates it. The levels of risky code (high, medium, low) are the scanners' own.

Semgrep's rules run in Opengrep, because it follows data from one function into another in the same file, which Semgrep's free version doesn't. That tells a helper that passes input on from one that returns something safe. Two things are adjusted for it:

- Python rules stay within one function. Following data further found 7 more holes on the OWASP Benchmark and flagged 9 more safe cases.
- In Ruby, a pattern that names a method without arguments, such as `Digest::SHA1.$FUNC`, is given to Opengrep with arguments too. Semgrep reads it that way, and the rules are written for Semgrep.

Opengrep is downloaded once from its GitHub releases, in the version that Vulnt was tested with. A file with another checksum is never kept and never run.

The report also shows your vulnerabilities over the last year, and which active repos lack Renovate, a lock file, checks on pull requests or pinned actions.

## Commands and files

```sh
./vulnt                   # scan everything, print the report and save it
./vulnt owner/repo        # scan one repo only
./vulnt --org name        # scan an organization's repos
./vulnt ./folder          # scan a repo on this computer, without asking GitHub
./vulnt report            # print the last report again, without scanning
```

A folder's scan reads its latest commit, so commit your changes first. It doesn't look at pull requests.

To print the last report of one repo or an organization, add it: `./vulnt report owner/repo` or `./vulnt report --org name`.

One repo can be anyone's, as long as your GitHub sign-in can read it. Only that repo is downloaded. For an organization, Vulnt downloads every repo there that you can read, so the first scan can take a while.

| Folder | What's in it |
| --- | --- |
| `reports/` | Every report, as a dated `.log` file |
| `results/` | The last scan as JSON, for your own scripts |
| `work/` | Copies of your repos, the rules and the vulnerability lists |

A single repo has its own three folders in `repos/<owner>/<repo>/`, an organization in `orgs/<name>/` and a folder in `local/`, so they never replace your full scan. Git ignores all of these folders, and only your user account can open them.

If one repo can't be read, the others are still scanned, and the report starts with "NOT COMPLETE" and names it. If a scanner fails altogether, Vulnt stops and keeps the last results. Opengrep and DeepSecrets only run again for a repo when its code or their rules changed.

### In a script or CI

```sh
./vulnt ./folder --fail-on keys,exploited,high
```

| Ends with | When |
| --- | --- |
| 0 | Everything was scanned, and `--fail-on` found nothing |
| 1 | The scan failed, or a repo could not be checked in full |
| 2 | The command is wrong |
| 3 | The scan found something that `--fail-on` names, in an active repo |

`--fail-on` takes `keys`, `exploited`, `critical`, `high`, `medium` and `low`. A level counts vulnerabilities and risky code, and includes everything above it.

## Settings

The defaults work without changes. To adjust them, make a file `vulnt.local.toml` with only the settings from [`vulnt.toml`](vulnt.toml) that you want to change. Git ignores it, so updates to Vulnt don't touch it. You can set:

- repos to skip
- how sure Semgrep's rules and zizmor must be
- when a key counts as unlikely, and how sure DeepSecrets must be
- files and folders to leave out of the risky code check, such as tests
- findings that you accept
- how long a repo counts as active after its last commit (365 days)
- the score that puts a vulnerability in the summary (9.0)

### Accept a finding

When you looked at a finding and it's fine, say why, and it stays out of the report until the day you choose:

```toml
[[accept]]
id = "CVE-2026-0001"     # or the name of a rule, such as "use-of-md5"
reason = "We never give it input from outside"
repo = "my-app"          # optional, and file = "tools/*" too
until = 2027-06-30       # optional
```

The end of the report lists what you accepted, so it's never forgotten.

## How accurate it is

Measured on 31 December 2026, with the default settings:

| What | Measured on | Result |
| --- | --- | --- |
| Leaked keys | [CredData](https://github.com/Samsung/CredData), 113 of its open-source repos with 4,303 labelled secrets, most of them test values | 90% of the labelled matches listed as likely keys were real. It found 28% of the secrets. With Gitleaks alone, that was 93% and 18% |
| Risky code, Java | [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) 1.2, 2,740 cases | Found 73% of the holes (1,029 of 1,415), and flagged 17% of the safe cases (228 of 1,325). With Semgrep and the same rules, that was 69% and 39% (970 and 512) |
| Risky code, Python | [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkPython) 0.1, 1,230 cases | Found 21% of the holes (94 of 452), and flagged 6% of the safe cases (43 of 778). With Semgrep and the same rules, that was 86 and 50. Without EyalSec's rules, it is 11% and 1% |
| Risky code, Python apps | [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), 66 apps that are unsafe on purpose, with 1,899 labelled holes | Found 19% of the holes, and 68% of what it flagged was a labelled hole. Without EyalSec's rules, that was 7% and 52%. Measured with Semgrep, before the rules ran in Opengrep |
| Vulnerable packages | `npm audit`, on 38 `package-lock.json` files | Listed 3,839 of the 3,847 vulnerabilities that npm reports, and 61 that it doesn't |

So treat the package results as close to complete, and the others as a strong first look. **A clean report isn't proof that your code is safe**, above all in Python. To repeat the OWASP measurements, run `.venv/bin/python tests/benchmark.py`.

The other languages have no such benchmark here. On the test files that come with the rules, in every language, Opengrep made 3,608 of Semgrep's 3,618 findings and 57 that Semgrep didn't. 31 of those are in Apex, which Semgrep's free version doesn't read.

## Privacy

- Vulnt only reads from GitHub. It never pushes, merges or comments, and it never runs code from the repos it scans.
- For a key that isn't on the main branch any more, the report says which other branches still have it, or that it's only in the history. Revoke it either way, because anyone who can read the repo can read its history.
- Keys are hidden in the report and results, also the unlikely ones. If one is still there, Vulnt stops without saving.
- **Reports contain lines of your private code.** Read one before you share it, and don't run Vulnt where the output is public, such as GitHub Actions in a public repo.

## Limits

- A full scan covers the repos that your own account owns. Scan organizations and other people's repos by name.
- It reads updates from Dependabot and from the Renovate app that Mend hosts on GitHub, not one you run yourself.
- Many short or simple passwords are still not found. DeepSecrets reads only the latest version, so a password without a known format that was deleted later can be missed.
- Opengrep follows data from one function into another only inside one file, and in Python only within one function, so it misses holes that span several files. It also flags code that turns out to be safe.
- Tests, copied-in libraries, minified files and files over 1 MB aren't checked for risky code. The report says how many.
- `pom.xml` and `requirements.txt` list only direct packages, so vulnerabilities in the packages those bring in aren't found. Lines such as `django>=4` have no exact version, so they are listed as not checked.
- It shows what brings a package in for npm, pnpm, Yarn, Bun, uv and Cargo. Some lock files don't tell, such as those of npm 6, or can't be read for this yet, such as pnpm's new v13 format. The report then names the file.
- It names the workspaces for pnpm only. Those in a folder named `docs`, `tests`, `e2e` or `examples` count as development, unless a workspace that you ship from the same lock file uses them. So does a pnpm project with its own lock file in such a folder. If the package is also in a lock file that names no workspaces, that file is listed next to them. A package that pnpm installs from a Git commit is checked by that commit, not by its name and version, so it gets no chain and no workspaces.
- The version with the fix comes from the version range in the advisory that the report names. Sometimes the advisory's own text says that later versions are affected too, so read it before you rely on the fix.
- It doesn't check Swift and CocoaPods packages.

## Work on Vulnt

After the first run, run the tests with:

```sh
.venv/bin/python -m pip install pytest
.venv/bin/python -m pytest -q
```

Found a bug or a wrong result? [Open an issue](https://github.com/enqop/vulnt/issues), but leave out private code and keys.

## License

[MIT](LICENSE). The scanners and rules have their own licenses. [Semgrep's rules](https://semgrep.dev/legal/rules-license) are only for your own internal use, so you can't offer them to others as a service.
