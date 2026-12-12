# Pentest Arsenal — Status & Plan

_As of 12 Dec 2026 · Krunal Savaliya_

**This file (`~/pentestArsenal/STATUS.md`, inside the git repo) is the source of truth.**
All arsenal work happens in WSL. The Desktop folder only holds the Excel tracker, which
arsenal reads through `/mnt/c`.

A web-app pentest + bug-bounty toolkit: a methodology checklist, a 221-case test
tracker, a WSL toolchain, and **arsenal** (v1.5.0), a scope-aware Python orchestrator
that runs the recon/enumeration pipeline with hard scope enforcement, per-tool
provenance, and candidate lists for manual testing. It never auto-exploits.

**v1.3.0 was the first release that had run end to end on a real target. v1.4.0 is the
first that has run on two different kinds:** a classic multi-page site
(testasp.vulnweb.com) and a single-page app on an IP address and port (OWASP Juice
Shop). Each showed what the other could not: sections 4.2, 4.3 and 5.

**v1.5.0 is the first whose "nothing" can be trusted.** It closed the gaps the two
runs had left (section 4.4): a tool that found nothing is no longer reported as a
tool problem, a tool whose requests failed says how many, a target that stopped
answering is left alone, and `arsenal doctor` compares every installed tool with the
version its template and parser were validated with.

---

## 1. What we built

### 1.1 Methodology checklist (Claude doc)
[Web App Pentest Checklist 2026](https://claude.ai/artifact/HzJS5VF7RAA5N8mX26PJQy): pre-engagement,
lab setup (WSL2 + Burp Pro, Firefox pentest profile, FoxyProxy, AI layer), recon, scanning,
exploitation quick-reference, post-exploitation, reporting.

### 1.2 Test-case tracker (Excel)
`WebApp_Pentest_Tracker_2026.xlsx`: 221 test cases mapped to OWASP WSTG and OWASP Top 10:2025 /
API Top 10 / LLM Top 10 / Agentic Top 10. Lives on Windows (edited in Excel); WSL reads it via
`/mnt/c/Users/ksava/OneDrive/Desktop/Pentest Arsenal/WebApp_Pentest_Tracker_2026.xlsx`.

### 1.3 WSL toolchain (Ubuntu 22.04, WSL2)
- **ProjectDiscovery suite** via `pdtm`: subfinder, dnsx, naabu, httpx, katana, nuclei, tlsx,
  alterx, asnmap, urlfinder, interactsh
- **Recon/scan:** amass (v5), puredns + massdns, gau, waymore, jsluice, ffuf, feroxbuster, arjun,
  wafw00f, graphw00f, dalfox, nmap, trufflehog, theHarvester 4.11.1, dnsReaper 2.0.3
- **theHarvester and dnsReaper, where they come from:** theHarvester from its git tag
  (`pipx install git+https://github.com/laramies/theHarvester@4.11.1`: the last release
  that runs on Python 3.12; its `master` needs 3.14 and uv). dnsReaper has no package to
  install — it runs from a checkout — so it is `punk-security/dnsReaper` at 2.0.3 in
  `~/pentestArsenal/dnsReaper`, with its own venv
  (`setuptools<81`: its google-cloud-dns needs `pkg_resources`) and a one-line wrapper
  in `~/.local/bin/dnsreaper`. The README has both installs.
- **Exploitation (manual):** sqlmap, ghauri, commix, jwt_tool, phpggc, ysoserial, detect-secrets
- **Wordlists:** SecLists, PayloadsAllTheThings, OneListForAll, Assetnote API routes, DNS lists
- **Installed but not used by arsenal:** xnLinkFinder (disabled, section 4.3)

### 1.4 arsenal — recon orchestrator (v1.5.0)

| Stage | Tools |
| --- | --- |
| passive | asnmap · subfinder + theHarvester + amass · dnsreaper · gau + waymore + urlfinder · trufflehog (if `github_org` set). The sources run side by side. *Skipped when the target is a private address.* |
| active | alterx → puredns · dnsx · naabu → nmap · httpx. Stops with the reason when no name resolves |
| crawl | katana (headless, seeded from known endpoints) · four jsluice passes over a copy of every script: URLs, bare API paths, methods, secrets |
| discover | ffuf + feroxbuster · arjun · a directory-listing check · wafw00f · tlsx · graphw00f / wpscan (tech-routed) |
| scan | nuclei (a template set per profile) · dalfox (on every parameterised endpoint) |

Behaviour that matters when you rely on it:

- **Scope guard.** Every host, IP and URL is checked against `scope.yaml` before use; exclusions
  win. A bare IP is out of scope unless covered by `in_scope.cidrs`, resolved by arsenal itself
  from an in-scope domain — and then for the rest of the engagement, across runs — or **the
  address the engagement is scoped to**. Dropped items go to `out_of_scope.log`.
- **The scope may be an address.** `domain: 172.24.77.67` is the target itself: in scope from the
  start, with no names to enumerate.
- **`ports` names what naabu scans.** `ports: [3000]` in `scope.yaml` replaces naabu's top 1,000
  (port 3000 is not among them). The list is validated before it reaches a command line; a bad
  one fails the stage with the reason.
- **The target itself is always enumerated.** The scope's root domains are added to the active
  stage regardless of what passive sources found.
- **`--tool` runs one tool inside its stage**, without the rest of it:
  `arsenal run juice --stage discover --tool listing`. The stage is **not** marked done unless
  every tool of it ran. Until v1.5 it was, and a full run that followed skipped the tools that
  had not.
- **A target that stops answering is left alone.** Before every tool that sends traffic to the
  target, arsenal opens one connection to it. If nothing answers three times, two seconds
  apart, the stage stops — `[discover] STOPPED: 172.24.77.67:3000 no longer accepts
  connections` — is marked `failed`, and nothing more is sent to it. Written after the target
  restarted under content discovery on 5 Dec (section 5.2).
- **A stage that ends with nothing usable is marked `failed`**, not `done`, so it is not skipped
  on resume, and `arsenal run` exits with code 1. The stage's name is in the line: until v1.5
  the console's markup took `[discover]` for a tag and it vanished.
- **A timed-out tool is killed with its whole process group.** No scanner outlives its stage. A
  profile may put a ceiling under a single tool (`caps` in `profiles.yaml`), for one that can
  run for an hour on a large target: under `quick`, 300 s for gau, waymore, urlfinder and
  theHarvester, 600 s for amass. A tool that hits it is reported like a timeout.
- **A tool that found nothing is not a tool problem.** `✓ subfinder (31.4s, nothing found)`. Its
  stderr is read for failures: a line that says it is information or a warning is not one (gau
  logs a missing `~/.gau.toml` on every run), a line with an error in it is (`⚠ waymore: no
  output after 21.2s; stderr → [ ERR ] …`). Exit codes that mean "found something"
  (`ok_exit_codes`, for nuclei and dalfox) are accepted only when output was written.
  `expect_output` is left on asnmap alone, which once wrote an empty file and exited 0; its
  warning says that nothing to report and a silent failure look the same.
- **nuclei counts its own requests.** With `-silent` it reports a target that never answered it
  as a clean scan: no finding, exit 0, nothing said. `-stats` prints a JSON line every few
  seconds, and the last one says how many requests failed. They are named with the findings
  (`— 65 error(s) on 5553 request(s)`); one in ten makes the run a warning; an empty result
  with failed requests is never reported as `nothing found`.
- **The active stage stops when no name resolves** — `[active] FAILED: no name in scope resolves
  (taarget.com): check the spelling, and that DNS works from here` — instead of running naabu,
  dnsx and httpx against nothing and reporting all three for writing nothing.
- **The passive stage runs its sources side by side.** asnmap first (it takes seconds), then
  subfinder, theHarvester, amass, gau, waymore and urlfinder together, and dnsReaper on the
  names they found. 129 s on testasp.vulnweb.com; the same tools took 200 s one after another
  on 5 Dec, without theHarvester's 125 s.
- **JS is read on a copy, in four passes.** The crawl stage downloads every script once, at the
  engagement's rate, into `recon/js/`, and the passes read the copies: `jsluice urls` for what
  looks like a URL; `jsluice-strings` for every string that is a root-relative path of two or
  more segments — how a single-page app names its API; `jsluice-methods` for the verb a script
  calls a path with (`POST /rest/user/login`, `PUT /rest/continue-code/apply/`);
  `jsluice-secrets` for secrets in the code.
- **Directory listings are looked for, not downloaded.** The discover stage asks the live host,
  at the engagement's rate, for the paths already known to it that could be a directory, and
  keeps the ones that answer with a listing and what it links to. On Juice Shop `/ftp` and
  `/ftp/quarantine`: `package.json.bak`, `encrypt.pyc`, `incident-support.kdbx`, four
  `juicy_malware_*` files. The names are for the tester to ask for by hand.
- **nuclei's templates are the profile's choice, and its `info` findings are kept.** `quick`
  runs exposures, misconfiguration and technologies (about 2,900 templates on this machine;
  186 s at 30 req/s on one host), `standard` adds six folders, `deep` is all of `http/` minus
  token-spray, credential-stuffing and OSINT. Until v1.5 every finding was stored as a `vuln`,
  and automatic mode found none on an application built to be vulnerable. A technology is now
  `tech`, any other `info` is `info` — one row per missing security header — and a finding names
  the host as the URL it was found on. Rows an engagement scanned under v1.4 still holds are
  moved to the new kinds, not deleted.
- **Candidate lists are filtered.** Archive junk (control characters, malformed parameter names,
  query strings on static files, every spelling of `../`) and real-time transport handshakes
  (`socket.io/` polling: a new URL per poll) are left out; a pattern whose only archived variants
  carry payloads gets a rebuilt sample with empty values; a parameter whose *value* is shaped like
  a file path is listed as an inclusion lead whatever its name.
- **Content discovery stores endpoints only:** success, redirect, 401 or 403, with a body, and not
  a traversal payload. 404/400 pages and 500s from a broken front page are dropped. Raw tool
  output keeps everything in `recon/`.
- **arjun looks for parameters on the front page and then on the parameterised endpoints known
  for that host** (up to 25), under the engagement's rate ceiling.
- **nmap's port-table name is not a detection.** When no fingerprint matches, nmap names the
  service after the port's registered name (`ppp` for 3000); arsenal stores that as unidentified.
- **Secrets never enter the store.** trufflehog results are stored as detector + location; so are
  jsluice's.
- **amass v5 is handled as what it is:** `enum` (the engine collects) then `subs` (prints the
  names). arsenal starts the engine only when none is running and stops, and reaps, the one it
  started; an engine that was already running is left alone. amass binds port 4000 on every
  interface.
- **`arsenal doctor` checks versions.** Each tool in `tools.yaml` carries `validated_with`, the
  version its template and parser were checked against on a real target. doctor reads what is
  installed — from the tool, its pipx package, or the Go module in the binary — and compares;
  `arsenal run` warns before the first stage when they differ. dnsReaper and graphw00f print no
  version; tlsx, graphw00f and wpscan have never been validated.
- **`arsenal sync` rewrites the tracker in place and keeps the file as it was** beside it as
  `<name>.bak.xlsx`. It changes only the Status and Notes columns of the Recon sheet.
- **`arsenal burp` feeds the application's own URLs** — the live hosts, the stored URLs that are
  endpoints of the application, and the candidate lists; 67 of the 141 stored URLs on Juice Shop
  are left out — through the proxy, whatever `no_proxy` says. A 4xx from the target counts as
  fed: Burp has it in the site map. It stops after three requests in a row without an answer and
  then names the Windows host's address as seen from WSL; `--list` prints the URLs and sends
  nothing.

```bash
arsenal doctor [--profile <p>] | init <name> --domain <host> [--cidr ...] [--ports ...] [--tracker <xlsx>]
arsenal run <name> --profile quick|standard|deep|stealth [--stage <s>] [--tool <t> ...] [--force] [--dry-run]
arsenal status | candidates | report | burp [--proxy <url>] [--list] | sync | triage | update | version
```

`config/tools.yaml` keys per tool: `sends_traffic`, `expect_output`, `ok_exit_codes`, `disabled`,
`validated_with`, `version_args`, `stats`. `config/profiles.yaml`: `rate`, `threads`, `wordlist`,
`katana_depth`, `fuzz_depth`, `caps`, `nuclei`.

### 1.5 Git repo and tests
`~/pentestArsenal` is a git repo (branch `main`): code, config/, tests/, README, ROADMAP, this file.
Wordlists, cloned tool repos, ARTEX, jars and backups are gitignored.
Tags: `v1.1.0` (as shipped) → `v1.2.0` (scope hardening) → `v1.3.0` (real-data fixes) →
`v1.4.0` (addresses, ports, JS endpoints) → `v1.5.0` (what a tool says about a target).

```bash
cd ~/pentestArsenal && python3 -m unittest discover -s tests -p 'test_*.py'     # 261 tests
```

Parser tests use output shapes taken from the tool versions installed on this machine. Seven run
real `tools.yaml` commands — jsluice's four passes, dalfox, and xnLinkFinder's — against a
throwaway local server, so they need no network. `arsenal sync` is tested against a generated
workbook with the real tracker's layout, `arsenal burp` against a recording proxy, the stages
against a real engagement whose runner only renders commands (so the checks are on the commands
that would run, not on stubs), the listing check against a copy of Juice Shop's listing page, the
store under four threads, and the version check against made-up binaries and packages.

---

## 2. Where the files are

| Path | What |
| --- | --- |
| `~/pentestArsenal/` (WSL) | Git repo: arsenal code, config, tests, README, this doc |
| `~/engagements/<name>/` (WSL) | Per-engagement output: scope.yaml, assets.db, recon/, recon/js/ (a copy of every script the crawl read), candidates/, report, logs |
| `~/engagements/vulnasp/` | First test engagement (testasp.vulnweb.com): all five stages run with `quick`; the passive stage re-run under v1.5 on 11 Dec (section 5.3) |
| `~/engagements/juice/` | Second test engagement (Juice Shop on `172.24.77.67:3000`). The discover stage was interrupted by the target's restart and finished without repeating the fuzzers (section 5.2); re-run under v1.5 on 11 Dec: the JavaScript passes, the listing check and the scan stage (section 5.3) |
| `~/engagements/_backup/` | Each engagement as it was under v1.4, before anything v1.5 wrote to it: `vulnasp-before-v1.5.tar.gz`, `juice-before-v1.5.tar.gz` |
| `~/engagements/*/console_*.log` | Console output of each stage as it ran |
| `C:\Users\ksava\OneDrive\Desktop\Pentest Arsenal\...\WebApp_Pentest_Tracker_2026.xlsx` | Tracker (edit in Excel) |
| `C:\...\Pentest Arsenal\arsenal-orchestrator\`, `arsenal-v1.1.tar.gz`, `PentestArsenal_Status.md` | **Stale. Superseded by this repo. Safe to delete** |

---

## 3. Environment notes

- `~/.bashrc` prepends `~/.pdtm/go/bin` to PATH (the ProjectDiscovery `httpx` must win over the
  Python package of the same name).
- `~/.local/bin/graphw00f` wraps the cloned repo; asnmap is authenticated with a PDCP API key.
- katana's headless mode needs no system browser: rod downloads Chromium to
  `~/.cache/rod/browser/` on first use (it did, and the crawl ran).
- trufflehog 3.99.9 lives in `/usr/local/bin` and tries to replace its own binary on every run.
  Without `--no-update` it exits 1 before scanning. The template carries the flag.
- amass 5.1.3 keeps its data in `~/.config/amass/asset.db`. That database ships with an example
  graph (`example.com`, AS 1234/5678, 192.168.0.x); ignore those in its output.
- **WSL runs in NAT mode** (`.wslconfig`: `networkingMode=nat`). From WSL, a service on Windows is
  not on 127.0.0.1 but on the Windows host's address (the default gateway, 172.24.64.1 today; it
  changes with the NAT subnet). This matters for `arsenal burp` when Burp runs on Windows, and on
  11 Dec it was measured how much:
  - Burp's listener was bound to `127.0.0.1:8080` on Windows. From Windows it worked (200, through
    Burp, to Juice Shop). From WSL neither `127.0.0.1:8080` nor `172.24.64.1:8080` reached it.
  - A temporary relay on Windows, bound only to `172.24.64.1` and forwarding to Burp's loopback
    port, worked from Windows itself (200 in 0.08 s) and never saw the connection from WSL: the
    Windows firewall drops it. No rule was added; that is a system setting.
  - So, for a feed from WSL: in Burp, *Proxy › Options › Proxy listeners*, bind the listener to
    the gateway address (not to loopback, and it need not be all interfaces), allow it through
    the Windows firewall, and run `arsenal burp <name> --proxy http://172.24.64.1:8080`. When
    nothing gets through, `arsenal burp` reads the gateway from the routing table and says this.
  - On 11 Dec what was verified instead: the 80 URLs `arsenal burp juice --list` names were sent
    from the Windows side through Burp, with arsenal's header and rate — all 80 answered
    (section 5.3).
  - On 12 Dec, with Burp and Juice Shop started again by Krunal, the listener was still on
    `127.0.0.1:8080`, and from WSL nothing reached it. So arsenal's own feed code was run on
    Windows instead — its `py` 3.12.7, the four libraries in a folder of their own, the repo read
    over `\\wsl.localhost`, a copy of the engagement — against the loopback listener:
    `burp: fed 80 urls through http://127.0.0.1:8080 (0 failed)`. Nothing of it was left on
    Windows. The feed itself is verified against a real Burp; the hop from WSL is the part nobody
    has seen work, and it depends on one thing: where the listener is bound.
- **httpx is v1.13.0** (updated 5 Dec). Its command in `tools.yaml` is valid for it and its output
  parses (title, status, content length). No other tool version changed.

### Fixed: every name lookup in WSL stalled about 5 seconds
Measured 5 Dec before the fix: a lone A lookup took ~40 ms, the combined A+AAAA lookup that the
system resolver does by default (so what curl and Python get) took 5.1 s, four times out of four.
One of the two parallel replies was being dropped between WSL and 8.8.8.8 and the resolver waited
out its timeout.

Fixed on 5 Dec by Krunal: `/etc/resolv.conf` now carries `options single-request`, with the
immutable flag put back on (`generateResolvConf` is off in `/etc/wsl.conf`, so the file is WSL's
to keep). Verified afterwards through the system resolver: github.com 54 ms, testasp.vulnweb.com
74 ms, oast.live 119 ms, chaos.projectdiscovery.io 227 ms, codeload.github.com 78 ms; curl's name
lookup 73 ms.

### Tool quirks worth knowing
- **xnLinkFinder v8.2 decides where its input comes from by whether stdin is a terminal.** On a
  terminal it uses `-i`; given anything else it reads stdin instead. A tool run by arsenal never
  has a terminal, so it read an empty stdin, wrote nothing and exited 0. It also writes
  `parameters.txt` into the current directory unless `-op` is given. It is disabled; see its entry
  in `config/tools.yaml`.
- **A single-page app answers every unknown path with its index page** (Juice Shop: 200, 9,984
  bytes, the same as `/`). ffuf's `-ac` and feroxbuster's own wildcard handling deal with it;
  without them a fuzzer reports the whole wordlist.
- **nuclei v3.11.1 does not say when its requests failed.** Against a port that accepts the
  connection and never answers, it exits 0, writes nothing, and prints nothing — in normal mode
  and with `-silent`, which arsenal uses. `-verbose` and `-debug` show `Could not execute request
  for … Client.Timeout exceeded`, and `-verbose` cannot be combined with `-silent` (`[FTL] both
  verbose and silent mode specified`). `-silent -stats` can: a JSON line on stderr every few
  seconds, the last one with `requests`, `errors` and `matched`. That line is what arsenal reads.
- **Even a healthy target fails a few requests**: 23 of about 4,300 on a lab server that answered,
  8 of 5,548 on Juice Shop. Hence one in ten, not one.
- **theHarvester 4.11.1 cuts the value of `-f` at its last dot** to name the two files it writes
  (`<prefix>.json`, `<prefix>.xml`): a dot in a directory name further up sends the report
  somewhere else. arsenal passes `recon/theHarvester.report` as the prefix. With `-b all` it took
  125–170 s on testasp.vulnweb.com, most of it sources that answer late or want an API key.
- **dnsReaper 2.0.3 prints its summary on stderr** (`We found 0 takeovers … Thats all folks!`) on
  a clean run that found nothing — which, read as "something on stderr", made a tool problem out
  of it. Without `--out` it drops `results.csv` into the current directory, so the path is named.
  Its JSON is an array written a finding at a time; the parser reads it line by line.
- **gau 2.2.4 logs `level=warning msg="error reading config: Config file ~/.gau.toml not found,
  using default config"` on every run** without that file — "error" and "not found" on stderr, on
  a clean run.
- **jsluice** (pinned to a 2024 commit): `query` on a local file prints one JSON-encoded value
  per capture and no file name, and ignores `#match?` predicates; `secrets` prints the secret
  itself, which the parser never stores.

---

## 4. Issues hit and fixed

### 4.1 Before the first real run
| Problem | Cause | Fix |
| --- | --- | --- |
| Every `pipx install` failed | pipx's shared venv had no pip | `rm -rf ~/.local/pipx/shared`, reinstall |
| httpx found 0 live hosts | Python `httpx` shadowed the PD build | `~/.pdtm/go/bin` first on PATH |
| testssl.sh missing | symlink loop | replaced by tlsx |
| OneDrive reverted config files | overwrite-rollback behavior | everything lives in the WSL git repo |
| Tool failures looked like "+0 assets" | runner hid errors | per-tool warnings with the real error line |
| 600+ noisy candidates per bucket | archived payload variants | pattern collapsing (v1.1), junk filter (v1.3) |
| Bare IPs passed scope | "no CIDRs defined" fallback allowed any IP | v1.2: IPs are opt-in |
| Secret values in store and report | trufflehog parser stored `Raw[:12]` | v1.2: detector + location only |
| Version metadata mismatch | pyproject 1.0.0 vs `__version__` 1.1.0 | kept in step since v1.2 |

### 4.2 Found by the first real end-to-end run (5 Dec 2026)
The common root cause: command templates and parsers had been written for *documented* or
*older* tool versions and never run against the installed ones.

| Problem | Fix |
| --- | --- |
| **Active stage never touched the target.** As soon as subfinder found one name, the apex domain was dropped; the stage enumerated a stale `www` name with no A record, reported success and was marked `done` | The scope's root domains are always enumerated; a stage with nothing usable is `failed`, and `arsenal run` exits 1 |
| **amass** failed on every run: v5 has no `-o`, and is built around a collection engine | `enum` then `subs -names`, with arsenal managing the engine (start if needed, stop what it started) |
| **jsluice** analysed nothing: in this build `-I` means "ignore string literals" | one run per JS URL with `-R`, so relative paths are resolved against their file |
| **dalfox** (v3.3, rewritten CLI) was invoked with a `file` subcommand that no longer exists, and ran with **no rate limit** (50 workers) | `scan -i file`, JSONL, `--rate-limit {rate}` |
| **trufflehog** exited 1 before scanning (self-update) | `--no-update` |
| **alterx** "no input found": `-l` does not read a file in this build | list piped in on stdin |
| **arjun** results were all dropped: params live in an inner object | parser reads the inner object |
| **trufflehog** location always "unknown source" | real key is `SourceMetadata.Data.Git{repository,file,line}` |
| **ffuf, feroxbuster and nmap** results were never ingested (no parsers); a missing first fuzzer skipped the second | parsers added; both fuzzers always run |
| **feroxbuster** parser expected `type: result`; the tool writes `type: response` | corrected against the real file (it had 3,295 lines, of which 2,983 were 404 pages) |
| **dalfox** stored its summary line as a finding on every run | `meta` line skipped; real shape from a local run |
| **feroxbuster** timed out at 20 minutes: it recurses to depth 4 with a 37,868-word list | `fuzz_depth` per profile (quick 1, standard 2, deep 4) |
| **nuclei** and **dalfox** exit 1 when they *find* something, which was reported as a tool failure | `ok_exit_codes`, accepted only with output |
| **urlfinder** reported `exit code -1`: a non-UTF-8 byte crashed arsenal's own output decoding | runner decodes with replacement |
| **A timed-out scanner kept running**: only the shell around it was killed | the runner kills the whole process group |
| **Candidate lists were 66% archive junk** (643 of 974 parameterised URLs; all 3 XSS candidates were junk) | structural junk filter; `params` went from 403 patterns to 9 real endpoints |
| The same host was stored twice (`http://h` and `http://h:80`) and split candidate patterns | default port stripped in the httpx parser and in samples |
| The report stated the profile of the `report` command, not the one the stages ran with | the profile in use is stored with the engagement |
| asnmap once wrote an empty file and exited 0: indistinguishable from a clean run | `expect_output` marks tools that must always write |

### 4.3 Found by the second real run: a single-page app on an address and port (Juice Shop, 5 Dec 2026)
The common root cause: arsenal was built around domain names, and its JS analysis had only ever
seen a site with one 27-byte script.

| Problem | Fix |
| --- | --- |
| **The target could not be scoped.** `domain: 172.24.77.67` is a bare IP, and the v1.2 rule (bare IPs are out of scope) rejected the target itself | an address scope is the target itself; address entries in `in_scope.domains` are taken out of the names to enumerate |
| **Port 3000 is not among naabu's top 1,000**, and there was no way to say "the app is on 3000" | `ports:` in scope.yaml → naabu `-p`, validated; `arsenal init --ports` |
| **nmap reported the service as `ppp`.** With no fingerprint match it names the port after its registered service (`method="table"`) | stored as unidentified, with the method |
| **xnLinkFinder had never run inside arsenal** (stdin, see section 3). It also left an empty `parameters.txt` in the current directory on every crawl — one was in `~`, one in the repo | disabled with the reasons in `tools.yaml`; its command fixed and tested for the day it is re-enabled; the stray files removed |
| **JS analysis found nothing useful.** `jsluice urls` returned 4 chunk imports from a 1.2 MB bundle that holds 42 API paths: a bare `/api/Users` has no host, extension or parameter. xnLinkFinder, run by hand, returned 5 links, all relative | new pass `jsluice-strings` (jsluice `query`): every string that is a path of two or more segments, made absolute against the file it came from. 59 endpoints on Juice Shop, in 1.1 s |
| **14 of 51 crawled URLs were `socket.io/` polling handshakes** (a timestamp and a session id each); two of them sat in `params.txt` | transport handshakes are left out of every candidate list and out of the crawl seeds |
| `.avif` was missing from the static list: 15 product images were about to be crawl seeds | added |
| **arjun found nothing on either real target**, because it only ever saw the front page (a 500 on one; a single-page app's index takes no parameters by construction). It also ran with no rate limit — it has `--rate-limit` | runs on the front page and then on up to 25 parameterised endpoints known for that host, with the engagement's rate ceiling. 27 parameters on Juice Shop |
| arjun's parser stored a found parameter as `url?param`; on a URL that already carries one (`?current=`) that read as `current=new` | one entry per URL with all its parameters blank: `?current=&new=` |
| **ffuf reported 33 "200" hits with no body** on the single-page app: answers cut off under 40 parallel connections, each path answering like any other by hand. Its `-ac` calibration handles the catch-all itself; these are different | a success with an empty body is not an endpoint (a 401/403 that lost its body still is) |
| **The target restarted mid-stage** and the stage, stopped by hand, stayed `running` in the store | a stage left `running` is announced and run again on the next run |
| **The report never mentioned the best finds.** `/ftp` (an open directory listing) and `/metrics` were in the store and in no candidate list — no bug-class hint claims them — and the report listed only candidate lists | a "Found by content discovery" section lists what the fuzzers found that the lists above do not |
| **`arsenal sync` rewrote the tracker with no copy of what it replaced**, and gave a traceback if the workbook was open in Excel | keeps `<name>.bak.xlsx`; says when it cannot write. Verified on a copy of the real tracker: only the 21 Status and 21 Notes cells of `01 Recon` differ; the Dashboard's 116 formulas, the dropdowns and the formats are intact |
| **`arsenal burp` counted every non-2xx answer as a failure**, though a 404 that came back through Burp is a URL in its site map; and `no_proxy` would have bypassed Burp silently | 4xx/5xx from the target counts as fed, the proxy's own 407/502/504 do not; each request is sent to the proxy explicitly. Verified against a recording proxy |
| The amass engine was left as a zombie after it was stopped (the tests warned about it) | the stopped engine is reaped |

### 4.4 Found while building v1.5 (10–11 Dec 2026)
Not by one run, but by checking each piece against the real tool on a real target — and by
running every tool against a lab server with nothing to find. The common root cause: arsenal
read what a tool *found*, and nothing else it said.

| Problem | Fix |
| --- | --- |
| **A tool that found nothing was reported as a tool problem.** dnsReaper printing `We found 0 takeovers` on stderr ended a run with "1 tool problem(s)"; gau's warning about a missing config file did the same on any target where it found nothing | stderr is read for failures: a line that says it is information or a warning is not one; a line with an error in it is. A clean empty result is `✓ tool (Ns, nothing found)` |
| **`expect_output` sat on three tools that can simply find nothing.** A misspelt domain produced dnsx "wrote nothing", httpx "wrote nothing" and naabu "no valid targets": three tool problems for one typo | the active stage stops when the resolvers keep nothing (`no name in scope resolves`); dnsx is flagged only when puredns had just resolved names from the same list; httpx is not handed an empty list. `expect_output` stays on asnmap alone (section 4.2) |
| **nuclei reported a target that never answered as a clean scan.** Seen first in a lab under load — 25 s, nothing found, on a server with ten missing headers — then reproduced: when its requests fail, nuclei exits 0, writes nothing and says nothing (section 3) | `-stats` with `-silent`; the last progress line is kept with the result. Failed requests are named with the findings, one in ten is a warning, and nothing-found-with-failures is a problem |
| **theHarvester's address for the target was dropped as out of scope** in a later run, although dnsx had resolved the same address a day before: what arsenal resolved was remembered for one process only | an address arsenal resolved is known for the rest of the engagement |
| **A finding was named after `172.24.77.67`**, without the port an application on 3000 lives on: nuclei's `host` field drops it when it reads its targets from a file | a finding is named after the origin of the URL it matched; the report's informational table gained a Host column |
| **Engagements scanned under v1.4 held nuclei's `info` findings as `vuln`**; a v1.5 re-run would have listed each under two headings | before a scan's results are stored, the old rows are moved to today's kinds and names — not deleted, so nothing is lost that today's template set no longer looks for. A row that stood for every matcher of a template ("HTTP Missing Security Headers") is replaced where today's run matched that template on the same host again |
| **`--tool` marked its whole stage `done`**, so a full run that followed skipped the tools that had not run. Found while writing the README | a stage run with `--tool` is left as it was, unless every tool of it ran; the run says so |
| **`--tool` printed a "skipped (not selected)" line for every other tool of its stage**, after saying so once | the one line stays, the seven go |
| **The console's markup ate brackets.** `[discover]` vanished from every FAILED line — the stage name — and `[INF]`, an IPv6 address or `[80, 443]` in a tool's message with it | text that goes into a log line is escaped |
| **A directory listing was not recognised unless its links ended in `/`**, and its breadcrumb, and a `..` link, were listed as entries | Juice Shop's serve-index marks a directory by its class, not by a slash; a link leading back to the listing itself, or up, is not an entry |
| **The method pass saw only string literals**, and missed the paths an app builds by concatenation (`this.hostServer +` a template string) | the callee and its whole first argument are captured together, in two queries (`client.post(…)`, `fetch(path, {method})`); the HTTP verbs are kept, the rest dropped |
| **`arsenal burp` said nothing for 8 s per URL** on a listener it could not reach: 11 minutes for the juice engagement, 20 for a port the firewall drops | it says how many it will send, stops after three in a row without an answer, and names the Windows host's address from the routing table. `--list` prints the URLs, for a feed from somewhere else |
| dnsReaper has no package to install; theHarvester's `master` needs Python 3.14; dnsReaper's requirements need `pkg_resources`, which setuptools 81 removed | dnsReaper from a checkout at 2.0.3 with its own venv, theHarvester from git tag 4.11.1, `setuptools<81` |
| Doctor's version check was wrong three ways before it was right: httpx read as 0.28.1 (the Python package in the user site, not the Go binary), dnsreaper as "3.12" (a traceback path), subfinder as "v2.17.0" | only a Python script is asked for a package version; the version pattern knows paths and words; the number is captured without its `v` |

---

## 5. The real runs

### 5.1 testasp.vulnweb.com (engagement `vulnasp`)

Target `testasp.vulnweb.com` (Acunetix's public test site), profile `quick`, rate ceiling 100
req/s. Its front page answers HTTP 500 (it was 200 on 26 Nov) and port 443 does not answer, which
shaped several results below.

| Stage | Outcome |
| --- | --- |
| passive | ~3 min. 1,380 URLs from the archives (gau 984, urlfinder 959 overlapping, waymore +1). 7 malformed archive URLs dropped by the scope guard. amass verified separately afterwards (1 name). |
| active | ~80 s after the fix. 1,272 permutations; 1 host resolves; port 80 open; nmap service record; 1 live host (IIS 8.5, ASP.NET). **The scope guard dropped `www.vulnweb.com`**, which alterx generated and which resolves. |
| crawl | katana headless ran (rod fetched Chromium). Starting from the front page alone it found 1 URL; seeded with known endpoints it found 2 real new ones (`/Templates/Login.asp`, `/Templates/Register.asp`) along with junk. The only JS file on the site is a 27-byte artifact. |
| discover | ~27 min, nearly all of it feroxbuster at depth 4. ffuf: 62 raw hits, 25 stored. feroxbuster: 3,295 raw responses, 83 stored. Real finds: `Templates/MainTemplate.dwt.asp`, FrontPage metadata under `_vti_cnf/`, ASP.NET `trace.axd` answering 403 site-wide. arjun wrote nothing (front page is a 500); no WAF; no TLS. |
| scan | ~3.5 min. nuclei in automatic mode executed **61 of 7,621** loaded templates: no findings. dalfox: 11,994 requests over 9 endpoints, all completed clean: no findings. |

What the engagement holds now: 1 live host, 1 service, 1,464 URLs, and candidate lists of
**9 parameterised endpoints, 2 SQLi, 1 file-inclusion, 3 IDOR, 2 SSTI, 1 upload, 1 admin**:

```
Login.asp?RetURL=                Register.asp?RetURL=/Login.asp?     Search.asp?tfSearch
showforum.asp?id=                showthread.asp?id=                   Templatize.asp?item=html/about.html
Templates/Login.asp?RetURL=      Templates/Register.asp?RetURL=       Login.asp?RetURL=&XNYy=
```

`Templatize.asp?item=html/about.html` is the strongest lead on the site: a parameter whose value
is a path on the server. No hint list catches it by name; the value rule does.

Some of this state was produced by re-reading output files on disk after a parser was corrected,
not by re-running tools: the nmap file, both fuzzers' files, and the removal of rows the first
ffuf parser had stored. `console_*.log` shows each stage as it actually ran.

### 5.2 OWASP Juice Shop on `172.24.77.67:3000` (engagement `juice`)

The user's own lab instance, offered for the tests that had not happened. A single-page app
behind hash routing, whose unknown paths answer 200 with the index page. Profile `quick`, rate
ceiling 100 req/s, scope `domain: 172.24.77.67` and `ports: [3000]`.

| Stage | Outcome |
| --- | --- |
| passive | skipped: the target is a private address, public sources hold nothing for it |
| active | ~17 s. naabu scanned port 3000 only and found it open; nmap: service not identified (port-table name `ppp`); httpx: `OWASP Juice Shop`, 200 |
| crawl | ~20 s. katana (headless): 57 URLs, 8 external links dropped by the scope guard. **jsluice-strings: 59 endpoints in 1.1 s** — the backend API (`/api/Users`, `/api/Products`, `/rest/user/login`, `/rest/2fa/setup`, `/rest/wallet/balance`, `/rest/admin`), plus 8 nested front-end routes. `jsluice urls`: 4 chunk imports. |
| discover | **The target restarted during this stage** (see below). ffuf: 617 s for 37,868 words at up to 100 req/s; 437 raw hits, of which 387 were HTTP 500 (every unknown `/api/…` path gets an error page), 33 were "200" with no body (answers cut off under load), and **13 are real**: `/ftp` (directory listing), `/metrics` (Prometheus metrics), `/api-docs/…` (Swagger), `/security.txt`, `/ftp/.env` (403), `/api/users` (401), `/media`, `/assets`, `/video`. feroxbuster: cut short after 13 responses, not repeated. arjun (run afterwards on the front page and the 5 known endpoints, at 30 req/s): **27 parameters**, among them the hidden `new` on `/rest/user/change-password?current=` and 12 on `/api/Challenges`. wafw00f: no WAF. tlsx: no TLS. |
| scan | ~32 s at 30 req/s. **nuclei in automatic mode: 10 s, no findings.** Run by hand with `info` included, it reports four, all `info`: the product is OWASP Juice Shop (three ways) — and stops there. The exposures on the target (`/metrics`, `/ftp`, `/api-docs`) it never looked at; ffuf found them. dalfox: 7 endpoints, all completed clean in 21 s (`incomplete: false`): the API answers in JSON and reflects nothing, so there is no reflected XSS to find. |

**Juice Shop restarted during the discover stage.** Its last answer came at 18:14:46, 25 s
after ffuf finished and as feroxbuster started; the port then refused connections until a new
process started at 18:16:08 (its own `process_start_time_seconds`). The stage was stopped at
once. Nothing unusual had been requested in those seconds — feroxbuster's 13 recorded paths were
all requested by ffuf as well, with the same statuses — and ffuf's empty-body answers are spread
over the whole run, so they do not show the server degrading towards the end. The cause is not
visible from WSL; the container's exit code or log on the machine that runs it would tell
(`docker inspect` → `State.OOMKilled`, `State.ExitCode`; `docker logs --tail 50`). The fuzzers
were not run again, and this engagement's `rate_limit` is now 30.

What the crawl and arjun together put in the candidate lists — **7 parameterised endpoints,
3 SQLi, 4 XSS, 2 SSTi, 3 IDOR, 1 upload, 6 admin**:

```
api/Challenges/?key=&q=&scope=&sort=&difficulty=&id=&category=&offset=&page=&description=&name=&tags=
rest/products/search?q=                    rest/user/change-password?current=&new=
rest/user/security-question?email=          rest/admin · rest/admin/application-configuration
```

`rest/products/search?q=` is where Juice Shop's SQL injection lives; `rest/admin/application-configuration`
is its configuration file. Two of these endpoints exist only as strings in the bundle, and the
parameters of `api/Challenges` and the hidden `new` only in what the API accepts: no crawl
would have shown them.

### 5.3 The v1.5 runs (11–12 Dec 2026)

Everything below ran with the code tagged v1.5.0, at each engagement's rate limit. The two
engagements were backed up first (section 2).

**Juice Shop** (`juice`, rate ceiling 30; HTTP 200 before and after every run):

| What | Outcome |
| --- | --- |
| JavaScript passes, with `--tool` | 6 s; 7 scripts downloaded once into `recon/js/`. jsluice: +10 URLs. jsluice-strings: +59 endpoints. **jsluice-methods: 26 endpoints with their method** — `POST /rest/2fa/setup`, `POST /rest/user/reset-password`, `PUT /rest/continue-code/apply/`, `GET, POST /rest/deluxe-membership`. jsluice-secrets: 0 |
| Listing check, with `--tool listing` | 4 s; 69 paths asked, 2 listings: `/ftp` (11 entries, among them `package.json.bak`, `encrypt.pyc`, `incident-support.kdbx`, `quarantine/`) and `/ftp/quarantine` (four `juicy_malware_*` files). Nothing downloaded |
| Scan stage | 208 s. **nuclei: 186 s, 13 findings** — 1 medium (`Prometheus Metrics - Detect`, at `/metrics`), 9 info (eight missing security headers, the public Swagger API), 3 tech (OWASP Juice Shop, google-font-api, qm-system); 8 errors on 5,548 requests. Under v1.4 automatic mode found none. dalfox: 21 s, 0 XSS on 7 endpoints |
| `arsenal burp --list` | 80 URLs, all of the one host; 67 of the 141 stored URLs are left out as not endpoints of the application |

The fuzzers were not run again (section 5.2).

**testasp.vulnweb.com** (`vulnasp`), the passive stage re-run to see the sources side by side:
**129 s wall-clock**. The same tools took 200 s one after another on 5 Dec, without theHarvester,
which alone takes 125 s. urlfinder finished at 31 s, subfinder and waymore together at 56 s, gau
and theHarvester last. gau 1,967 URLs (14 out of scope dropped), urlfinder 959, waymore 569,
subfinder 2 names, amass 1, asnmap one CIDR (`44.224.0.0/11`). theHarvester: four addresses and
one URL for the domain, its report under `recon/theHarvester.json`. dnsReaper: nothing to take
over — and no tool problem. No e-mail addresses.

**A lab with nothing to find**: a local server with one page and 404 for everything else, and a
name that does not resolve. Every tool was run through arsenal to see how a clean empty result
reads: `✓ arjun (1.6s, nothing found)`, `✓ tlsx (1.0s, nothing found)`, `✓ dnsreaper (2.9s,
nothing found)`, `✓ subfinder (31.4s, nothing found)`, `✓ urlfinder`, `✓ puredns`, `✓ gau
(108.6s, nothing found)`. The unresolvable name ended the active stage with one line and no tool
problem. This is also where the first empty nuclei result appeared (section 4.4).

**nuclei on a port that never answers**, one template, through arsenal: `⚠ nuclei: no finding,
and 2 error(s) on 1 request(s): the target did not answer it as it should have.`

**The alive check through the real CLI**: a throwaway local server; the active stage found it
with real naabu, nmap and httpx. With the server stopped, the discover stage said
`[discover] STOPPED: 127.0.0.1:38917 no longer accepts connections`, `arsenal run` exited with
code 1 in 4 s, and no tool command was logged.

**Burp.** Its listener is on Windows' loopback, which WSL cannot reach (section 3). The 80 URLs
of `arsenal burp juice --list` were sent from the Windows side through `127.0.0.1:8080`, one at
a time, with arsenal's `User-Agent` and at 30 a second: **all 80 answered** — 41 × 200, 2 × 301,
3 × 400, 16 × 401, 1 × 403, 17 × 500, all Juice Shop's own answers and none of the proxy's 407,
502 or 504. They are in Burp's site map under `http://172.24.77.67:3000`. From WSL, `arsenal burp`
stops after three and says what to change.

**12 Dec: Burp and Juice Shop started again, the listener still on loopback.** arsenal's own feed
code was then run on Windows — against that listener, and on a copy of the engagement (section 3):
`burp: fed 80 urls through http://127.0.0.1:8080 (0 failed)`, in 9 s, the same 80 URLs it lists in
WSL. The feed itself is verified against a real Burp. From WSL it still stops after three: the
listener has to be bound to more than loopback for that hop to exist.

---

## 6. Current progress

- [x] Checklist doc, Excel tracker, WSL toolchain
- [x] Git repo, tags v1.1.0 → v1.5.0, 261 tests
- [x] **Every stage run on two real targets** (quick profile) and validated against real output;
  on Juice Shop the discover stage without a complete feroxbuster run
- [x] DNS stall fix
- [x] `arsenal sync` verified on a copy of the real tracker; `arsenal triage` verified to refuse
  without `ai.allowed`
- [x] The v1.5 items of 10 Dec: doctor checks versions; nuclei template sets per profile, with
  `info` findings kept; `--tool`; a clean Burp feed; API endpoints with their methods; a gentler
  default (the alive check, and a rate ceiling every tool respects); a parallel passive stage
  with time caps; dnsReaper, `jsluice secrets`, theHarvester
- [x] `arsenal burp` against a real Burp — **the feed code itself**, run on Windows against the
  loopback listener on 12 Dec: 80 of 80 URLs fed, 0 failed
- [ ] `arsenal burp` **from WSL**: needs Burp's listener bound to the Windows host's address on
  the WSL network, and let through the firewall (section 3)
- [ ] `arsenal triage` with `ai.allowed: true` (a decision per engagement)
- [ ] A complete feroxbuster run at depth 1 on a target
- [ ] `standard`, `deep` and `stealth` on a target

---

## 7. Known limitations, and what is not verified yet

Read this before trusting a "0 findings" or an empty list.

- **Only the `quick` profile has ever run.** `standard`, `deep` and `stealth` are untested on a
  target (stealth's commands are checked by a test, not by a run), and so are the `standard` and
  `deep` nuclei template sets.
- **nuclei is not a test for SQL injection, SSRF or access control.** With the quick set it found
  the Prometheus metrics on Juice Shop (medium) and eight missing headers, where automatic mode
  found nothing. testasp.vulnweb.com has not had its scan stage re-run under v1.5.
- **"Nothing found" rests on a reading of stderr.** A tool that fails with none of the failure
  words (`_FAILED_IN` in `pipeline.py`) and no error tag is reported as having found nothing.
  nuclei is protected by its own count of failed requests; the other tools are not.
- **The JS path rule is a shape rule.** It keeps nested front-end routes as well as API paths (8
  of 59 on Juice Shop), and it drops an endpoint whose path holds an expression in the middle
  (`/rest/basket/${id}/checkout`): a leading one (`${hostServer}/rest/2fa/setup`) is fine. A
  method is read from a call (`client.post(path)`, `fetch(path, {method})`); a path called
  through a wrapper arsenal does not know has none.
- **arjun** runs on at most 25 endpoints per host, GET parameters only.
- **xnLinkFinder is disabled.** Its entry in `tools.yaml` has the reasons and a working command.
- **Not exercised on real data:** trufflehog (no `github_org` was set), the tlsx parser (tlsx has
  only run on plain-HTTP targets), graphw00f, wpscan (not installed), feroxbuster at depth 1 (its
  Juice Shop run was cut short by the restart; the parser was verified on the testasp file).
  dnsReaper has run only on names with nothing to take over; the shape of a finding comes from an
  unclaimed address made up for the purpose.
- **`arsenal burp` has not reached a real Burp from WSL.** The feed code has run against a real
  Burp — from Windows, on a copy of the engagement: 80 of 80 fed, 0 failed (section 5.3). From
  WSL it depends on Burp's listener being bound to more than loopback. `arsenal triage` has only
  been seen refusing.
- **A lab application restarted under content discovery** at up to 100 req/s with 40 parallel
  connections (section 5.2). The cause was not visible from WSL. The fuzzers now stop when the
  target stops answering; on a target that matters, start from a lower `rate_limit`.
- **The store keeps junk URLs.** The candidate lists and the Burp feed filter them.
- **Tools update, and a version check is only as good as its pins.** `arsenal doctor` compares
  what is installed with `validated_with`. Three tools have no pin because they have never run
  on real output (tlsx, graphw00f, wpscan), and two print no version at all (dnsReaper, graphw00f).

---

## 8. Roadmap

Since 10 Dec 2026 the roadmap has its own file, so the plan is not kept in two
places: [ROADMAP.md](ROADMAP.md). It holds where the project is (stage by stage),
what does not change, and what comes next — v1.6 external intelligence and the rest
of what v1.5 started, v1.7 the bug-bounty operating model, v2.0 the AI layer.
