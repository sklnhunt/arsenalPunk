# Pentest Arsenal — Status & Plan

_As of 15 Dec 2026 · Krunal Savaliya_

**This file (`~/pentestArsenal/STATUS.md`, inside the git repo) is the source of truth.**
All arsenal work happens in WSL. The Desktop folder only holds the Excel tracker, which
arsenal reads through `/mnt/c`.

A web-app pentest + bug-bounty toolkit: a methodology checklist, a 221-case test
tracker, a WSL toolchain, and **arsenal** (v1.5.1), a scope-aware Python orchestrator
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

**On 13 Dec the other three profiles ran for the first time** — `stealth`, `standard`
and `deep` — on five hosts of a production domain that sits behind a CDN, under a
private bug-bounty programme (section 5.4). Each ran from end to end. They also showed
what no lab had: a stored URL is not checked against the scope when a later stage uses
it, a template can send a request outside the scope, a secret stands in a report, and a
CDN refused one tool and arsenal reported "0 paths found".

**v1.5.1 holds the scope where those runs showed it slipping** (section 4.5): a stored
address is checked again wherever a list is built from it, a template that would ask
another host is not run, the crawler stays on the hosts it is given, what a finding
extracts is stored by name, a dry run writes nothing, and a redirect is followed only where
the scope covers — the address it leads to becomes a live host of its own. It is held by
297 tests and by one run of every stage through the real `arsenal run` on a lab built for
it (section 5.5). Its **crawl and scan** stages have run on a real site since, on Juice Shop
(section 5.6); **its passive, active and discover stages have not.** And one thing it does
not hold: the headless crawl is a browser, and it loads what an in-scope page references, on
any host (section 7). The rest of what 13 Dec found is open, in section 7.1.

**Since the release, in the working tree and not released yet: what a tool reports**
(section 4.6). A fuzzer refused on the front page is named and not run, instead of
"+0 paths found"; a name served through a CDN is not port-scanned and nmap is not run on the
CDN's address; a tool's legend is not an error; an archive source that finds nothing says which
of its sources did not answer, and one that stored addresses here before and then wrote
nothing is a warning; gau is asked for every name in scope; and an address whose port does
not match its scheme can no longer stop the crawl. 319 tests. **None of it has run against a
real target.** The headless crawl stays as it is (14 Dec).

**On 19 Dec the working tree gained a `surface` stage** — Shodan, Censys, Google dorks and
GitHub code search, with no traffic to the target — and lost `wpscan` and `graphw00f`
(section 4.7). The scheduler foundation is in the working tree too: discover now runs
one task per live host, and the surface APIs have per-run query budgets (section 4.8).
The working tree now has 369 tests. On 19 Dec the surface stage ran with real Shodan and
GitHub keys over four scoped subdomains; Censys was skipped for lack of an
organization_id and the Google dorks were not executed (section 5.7).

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
  wafw00f, dalfox, nmap, trufflehog, theHarvester 4.11.1, dnsReaper 2.0.3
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

### 1.4 arsenal — recon orchestrator (v1.5.1)

| Stage | Tools |
| --- | --- |
| passive | asnmap · subfinder + theHarvester + amass · dnsreaper · gau + waymore + urlfinder · trufflehog (if `github_org` set). The sources run side by side. *Skipped when the target is a private address.* |
| surface | Shodan + Censys by domain, CIDR and target address · Google dorks (query list; optional API results) · GitHub code search. Built in; no target traffic. Keys in `~/.config/arsenal/keys.yaml` (or `ARSENAL_KEYS`) |
| active | alterx → puredns · dnsx · naabu → nmap · httpx. Stops with the reason when no name resolves |
| crawl | katana (headless, seeded from known endpoints) · four jsluice passes over a copy of every script: URLs, bare API paths, methods, secrets |
| discover | ffuf + feroxbuster · arjun · a directory-listing check · wafw00f · tlsx |
| scan | nuclei (a template set per profile) · dalfox (on every parameterised endpoint) |

**Two tools were removed on 19 Dec 2026:** graphw00f and wpscan — neither
had a parser, neither was validated on real data, and they are not to be used.

Behaviour that matters when you rely on it:

- **Scope guard.** Every host, IP and URL is checked against `scope.yaml` when it enters the
  store and before a tool is given it; exclusions win. A bare IP is out of scope unless covered
  by `in_scope.cidrs`, resolved by arsenal itself from an in-scope domain — and then for the
  rest of the engagement, across runs — or **the address the engagement is scoped to**. Dropped
  items go to `out_of_scope.log`. **Since 13 Dec the same check runs again wherever a list is
  built from what is stored** — the scripts the crawl reads, the hosts the discover and scan
  stages work on, the candidate lists, the Burp feed — and a stage says what it left alone
  (`left alone: 4 live host(s) outside the scope: …`). Two holes this closed are in section 4.5.
- **Redirects are followed by arsenal, not by httpx.** httpx is run without `-fr`. A 3xx is
  stored as a `redirect` with the address it points to; arsenal follows it to that address
  only, at most three in a row and each address once. An address the scope covers becomes a
  live host of its own (a front end on one name, its API on another). One it does not cover is
  not requested: `httpx: … redirects to …, which the scope does not cover: not followed. Add
  it to scope.yaml if the programme allows it`. The report has a *Redirects* table.
- **The crawler stays on the hosts it is given.** katana's own scope is the root domain of
  each seed, and it navigates to what it finds there: on 13 Dec an engagement narrowed to
  five hosts had its crawl report 1,538 addresses on 26 other hosts of the domain. It is now
  given each seed's own name as its scope (`-fs fqdn`) and follows no redirect (`-dr`). What
  that does not hold is in section 7: the headless crawl is a browser.
- **A dry run writes nothing.** `--dry-run` prints the commands and changes nothing: no stage
  is marked, and nothing is filed — also when `--tool` narrows the run.
- **The scope may be an address.** `domain: 172.24.77.67` is the target itself: in scope from the
  start, with no names to enumerate.
- **`ports` names what naabu scans.** `ports: [3000]` in `scope.yaml` replaces naabu's top 1,000
  (port 3000 is not among them). The list is validated before it reaches a command line; a bad
  one fails the stage with the reason.
- **A name served through a CDN is not port-scanned.** dnsx's records say which names end their
  CNAME chain in a CDN's domain, and their address is the CDN's, not the target's. Since 14 Dec
  naabu is not given them — nor a name that shares one of their addresses — and nmap is not run
  on those addresses, also for ports an earlier run stored there. httpx still asks the names for
  web pages: `naabu: 2 name(s) served through a CDN — their address is the CDN's, not the
  target's — are not port-scanned, and nmap is not run on them: … httpx still asks them for web
  pages (ports 80,443)`. What the rule does not see is in section 7.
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
  logs a missing `~/.gau.toml` on every run), a line that explains a notation is not one either
  (dnsReaper prints its legend on every run), a line with an error in it is (`⚠ waymore: no
  output after 21.2s; stderr → [ ERR ] …`). Exit codes that mean "found something"
  (`ok_exit_codes`, for nuclei and dalfox) are accepted only when output was written.
  `expect_output` is left on asnmap alone, which once wrote an empty file and exited 0; its
  warning says that nothing to report and a silent failure look the same. **An archive source
  that finds nothing says what that is made of**: gau runs with `--verbose` and its line names
  each of its sources that did not answer — `✓ gau (62.9s, nothing found; 1 source did not
  answer: alienvault)` — because one that does not answer is not a failure of gau. And a
  source that has stored addresses in this engagement before and then writes nothing is a
  warning (`expect_output_once_found`, on gau, waymore and urlfinder): `⚠ gau: wrote nothing
  in 233.3s, and 46,702 address(es) of this engagement were gau's on an earlier run: it may
  have been refused by its sources`. From a target it has nothing for, and on a first run,
  it is `nothing found`.
- **nuclei counts its own requests.** With `-silent` it reports a target that never answered it
  as a clean scan: no finding, exit 0, nothing said. `-stats` prints a JSON line every few
  seconds, and the last one says how many requests failed. They are named with the findings
  (`— 65 error(s) on 5553 request(s)`); one in ten makes the run a warning; an empty result
  with failed requests is never reported as `nothing found`. The count is nuclei's own and with
  some template sets reads above the wire (section 4.5): it is a measure of failure, not of
  the rate.
- **The active stage stops when no name resolves** — `[active] FAILED: no name in scope resolves
  (taarget.com): check the spelling, and that DNS works from here` — instead of running naabu,
  dnsx and httpx against nothing and reporting all three for writing nothing.
- **The passive stage runs its sources side by side.** asnmap first (it takes seconds), then
  subfinder, theHarvester, amass, gau, waymore and urlfinder together, and dnsReaper on the
  names they found. 129 s on testasp.vulnweb.com; the same tools took 200 s one after another
  on 5 Dec, without theHarvester's 125 s.
- **External intelligence is its own `surface` stage**, after passive and before active:
  Shodan and Censys by domain, CIDR and target address; Google dork queries (and their
  in-scope results with a Google key); GitHub code search. It sends no traffic to the
  target, so `stealth` keeps it. Keys are optional in `~/.config/arsenal/keys.yaml` (or
  `ARSENAL_KEYS`); a missing key skips that provider; responses cache under
  `recon/surface/cache/`. **A third party's attribution is not a scope grant:** a
  hostname passes the scope check, and an address is stored only when the scope already
  covers it. GitHub hits keep repository and path, never the matched fragment; the
  report has an *External intelligence* section that labels it as leads.
- **Discover runs one task per live host.** `arsenal/scheduler.py` runs the host tasks
  through a dependency-aware scheduler, at most `workers` at once (the profile's
  `workers`, overridden by `--workers`), never two for the same host. Each worker
  gets an equal share of the engagement's rate ceiling through a thread-local rate
  override; one host keeps the full ceiling. If a task fails, the stage's cancel
  signal is set, other tasks stop before their next tool, and the stage fails. Task
  starts/finishes are in the store's `tasks`/`events` tables; a dry run writes none.
- **External APIs are throttled and budgeted.** Shodan one request a second, Censys
  25 a second, GitHub code search one every six seconds. `limits` in keys.yaml caps
  queries per run per provider; Censys `tier` sets a conservative default (free and
  starter 5, search 20, core 50) and caps an explicit budget. Cached responses do not
  use the budget.
- **Risky capabilities need approval.** `arsenal/capabilities.py` gives every pipeline
  tool a risk tier and registers `validate.sqli` outside the pipeline; the approval
  queue (`arsenal request` → `arsenal approve`) runs it only after a person approves
  and keeps its command and output under `evidence/`. The target is scope-checked at
  request and again at approval.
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
  moved to the new kinds, not deleted. **The templates of a set that send a request to another
  host are not run.** They are read off the templates before each scan — 17 under `quick`, 18
  under `standard`, 19 under `deep` on a checkout of December 2026 — are named in the log with
  the hosts they ask, and are listed in `recon/nuclei_left_out.txt`. A finding matched outside
  the scope is dropped as it is filed.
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
- **A fuzzer is not run on a host that refuses it on the front page.** Before ffuf or
  feroxbuster is given its wordlist, it asks once for the front page with its own client. If
  that is refused — not a 2xx and not a 3xx — where httpx was not, the fuzzer is not run on that
  host and says so: `ffuf: not run on host: the target answers its request for the front page
  with 403, where httpx was answered 200. Every path would read the same, and ffuf's own
  calibration would report it as 0 paths found`. Until 14 Dec that read `✓ ffuf (+0 paths)`.
  A dry run makes no request.
- **An address whose port does not match its scheme is left alone** (`https://host:80/…`,
  `http://host:443/…`, as the archives spell some): it is not asked for, and its failure is not
  counted against the host. Three addresses in a row that cannot be fetched stop the crawl
  only if the host itself has stopped answering.
- **nmap's port-table name is not a detection.** When no fingerprint matches, nmap names the
  service after the port's registered name (`ppp` for 3000); arsenal stores that as unidentified.
- **Secrets never enter the store.** trufflehog results are stored as detector + location; so are
  jsluice's, and since 13 Dec so is what a nuclei finding **extracts** (`API_key=<value not
  stored>`, and the same for anything shaped like a key). `arsenal report` redacts rows an
  earlier version stored as they came. The tool's own file, `recon/nuclei.out`, is not rewritten.
- **The report opens with what to look at first.** *Look at these first* names, by class, the
  vulnerabilities, the exposed credentials and files (a credential before a bucket), directory
  listings, secrets in code, XSS, takeovers and sensitive paths. Until 13 Dec a credential
  disclosure on a production host was one informational row of 72. Findings about hosts the
  scope does not cover are not in the report at all.
- **amass v5 is handled as what it is:** `enum` (the engine collects) then `subs` (prints the
  names). arsenal starts the engine only when none is running and stops, and reaps, the one it
  started; an engine that was already running is left alone. amass binds port 4000 on every
  interface.
- **`arsenal doctor` checks versions.** Each tool in `tools.yaml` carries `validated_with`, the
  version its template and parser were checked against on a real target. doctor reads what is
  installed — from the tool, its pipx package, or the Go module in the binary — and compares;
  `arsenal run` warns before the first stage when they differ. dnsReaper prints no version;
  tlsx first read real TLS output on 13 Dec and has no pin yet.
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
`validated_with`, `version_args`, `stats`; since 14 Dec `expect_output_once_found` (a source
that has stored something here before may not come back empty), `source_failed` (what a
source says of its own sources that did not answer) and `refusal_check` (the one request
that decides whether a fuzzer is run). `config/profiles.yaml`: `rate`, `threads`,
`wordlist`, `katana_depth`, `fuzz_depth`, `caps`, `nuclei`.

### 1.5 Git repo and tests
`~/pentestArsenal` is a git repo (branch `main`): code, config/, tests/, README, ROADMAP, this file.
Wordlists, cloned tool repos, ARTEX, jars and backups are gitignored.
Tags: `v1.1.0` (as shipped) → `v1.2.0` (scope hardening) → `v1.3.0` (real-data fixes) →
`v1.4.0` (addresses, ports, JS endpoints) → `v1.5.0` (what a tool says about a target) →
`v1.5.1` (the scope held where a list is built from the store, and in what a tool does on
its own).

```bash
cd ~/pentestArsenal && python3 -m unittest discover -s tests -p 'test_*.py'     # 369 tests (297 at v1.5.1)
```

Parser tests use output shapes taken from the tool versions installed on this machine. Ten run
real `tools.yaml` commands against a throwaway local server, so they need no network: jsluice's
four passes, dalfox, xnLinkFinder's, httpx on a redirect, and the fuzzers' front-page check
with ffuf and feroxbuster. `arsenal sync` is tested against a generated
workbook with the real tracker's layout, `arsenal burp` against a recording proxy, the stages
against a real engagement whose runner only renders commands (so the checks are on the commands
that would run, not on stubs), the listing check against a copy of Juice Shop's listing page, the
store under four threads, and the version check against made-up binaries and packages.
The `surface` tests use local API doubles; they need no key and no network.
The scheduler tests cover dependencies, real concurrency, per-host lanes, failure
handling and the task/event ledger.

---

## 2. Where the files are

| Path | What |
| --- | --- |
| `~/pentestArsenal/` (WSL) | Git repo: arsenal code, config, tests, README, this doc |
| `~/engagements/<name>/` (WSL) | Per-engagement output: scope.yaml, assets.db, recon/, recon/js/ (a copy of every script the crawl read), candidates/, report, logs |
| `~/engagements/vulnasp/` | First test engagement (testasp.vulnweb.com): all five stages run with `quick`; the passive stage re-run under v1.5 on 11 Dec (section 5.3) |
| `~/engagements/juice/` | Second test engagement (Juice Shop on `172.24.77.67:3000`). The discover stage was interrupted by the target's restart and finished without repeating the fuzzers (section 5.2); re-run under v1.5 on 11 Dec: the JavaScript passes, the listing check and the scan stage (section 5.3); under v1.5.1 on 14 Dec: the crawl and the scan (section 5.6) |
| `~/engagements/honda-stage12/`, `tesla-stage12/` | 19 Dec: passive and surface on two subdomains of each brand, then a bounded active + discover run (sections 5.7–5.8); real Shodan and GitHub keys, Censys skipped without an organization_id |
| `~/engagements/_backup/` | Each engagement as it was under v1.4, before anything v1.5 wrote to it: `vulnasp-before-v1.5.tar.gz`, `juice-before-v1.5.tar.gz`; and `juice-before-v1.5.1.tar.gz`, before the run of 14 Dec |
| `~/engagements/honda-survey/` | 13 Dec: the passive survey of a production domain that chose the five hosts of the runs below. Wildcard scope, 10 req/s; 4,260 names, 46,755 archived URLs |
| `~/engagements/honda-stealth/`, `honda-standard/`, `honda-deep/` | 13 Dec: the three profiles that had never run, on five hosts of that domain (section 5.4). **`honda-standard/recon/nuclei.out` — the tool's own file, which arsenal does not rewrite — holds a key that a nuclei finding extracted.** It is not in that store or report since the same day (section 4.5). Treat the file as sensitive |
| `~/engagements/_nuclei-templates-no-default-logins/` | A copy of the nuclei templates with `http/default-logins` emptied, made on 13 Dec so that no default-login attempt is made on this target. It is used only when **both** `NUCLEI_TEMPLATES_DIR` and `NUCLEI_TEMPLATES_DIRECTORY` point at it (section 5.4). It is a snapshot: it does not follow `nuclei -update-templates` |
| `~/engagements/*/console_*.log` | Console output of each stage as it ran |
| `C:\Users\ksava\OneDrive\Desktop\Pentest Arsenal\...\WebApp_Pentest_Tracker_2026.xlsx` | Tracker (edit in Excel) |
| `C:\...\Pentest Arsenal\arsenal-orchestrator\`, `arsenal-v1.1.tar.gz`, `PentestArsenal_Status.md` | **Stale. Superseded by this repo. Safe to delete** |

---

## 3. Environment notes

- `~/.bashrc` prepends `~/.pdtm/go/bin` to PATH (the ProjectDiscovery `httpx` must win over the
  Python package of the same name).
- asnmap is authenticated with a PDCP API key.
- External-intelligence keys live in `~/.config/arsenal/keys.yaml` (or `ARSENAL_KEYS`);
  `arsenal doctor` reports which are present, never their values. The same file carries
  `limits` (per-run query budgets) and Censys `tier`. No provider key has been used yet.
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
- **Akamai's Kona rules refuse ffuf on sight** (four of five `honda.com` hosts, 13 Dec): 403 on
  every path, and ffuf's `-ac` then filters the 403 and reports 0 paths. feroxbuster, nuclei,
  dalfox, httpx, Python and a headless browser were answered by the application from the same
  machine. A `curl -A "<nuclei's User-Agent>"` is refused too, so a User-Agent test proves
  nothing about whether a tool gets through; only the tool's own request does.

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

### 4.5 Found on 13 Dec, and fixed in v1.5.1

Found by the first runs of `stealth`, `standard` and `deep` (section 5.4), and one of them
while preparing this release; fixed in v1.5.1. The common root cause of the scope rows: the
guard stood at the door of the store and of each command line, and not where a list is built
from what is already stored, nor in what a tool does on its own once it has started.

| Problem | Fix |
| --- | --- |
| **A stored address was not checked again when a later stage used it.** The crawl's script list and the candidate lists were built from every stored URL, and no stage asked whether a live host was still in scope | the scope is checked wherever a list is built: the live hosts of crawl, discover and scan (`_live`), the scripts the crawl reads (`crawl`, `_fetch_scripts`), the candidate lists (`candidates._analyze`), the Burp feed (`integrations`); and arsenal's own fetch (`web.get`) refuses an address outside the scope. A stage says what it left alone |
| **The crawler's own scope was the root domain of each host it was given.** katana navigates to what it finds within it, whatever the engagement's `scope.yaml` says | it is given each host's own name as its scope (`-fs fqdn`): it stays on the live hosts, which are in scope by then. See the numbers below |
| **A nuclei template could send a request outside the scope.** The guard checks the hosts it hands to nuclei and cannot see what a template asks for. One of the `deep` set asked a third-party host for the domain's tenant, and the finding was stored under that host | the templates are read before each scan for a request to a host other than the target's — `@Host:` on a raw request, an absolute `path:` — and those are left out with `-et`: 17 under `quick`, 18 under `standard`, 19 under `deep`, about 850 in automatic mode. Named in the log, listed in `recon/nuclei_left_out.txt`, counted by `arsenal doctor`. A finding whose `matched-at` is outside the scope is dropped as it is filed; the report leaves out such rows from an earlier store |
| **What a nuclei finding extracted was stored and printed as it came.** A credential-disclosure template writes the key it found into its result | `extracted` is stored redacted — `API_key=<value not stored>`, and the same for anything shaped like a key — and `arsenal report` goes through rows an earlier version stored as they came. The tool's own file, `recon/nuclei.out`, is not rewritten |
| **A finding nobody weighed.** A credential disclosure on a production host was one informational row of 72 | the report opens with *Look at these first*: by class, the vulnerabilities, the exposed credentials and files, directory listings, secrets in code, XSS, takeovers, sensitive paths |
| **A dry run marked its stage `done`**, so the real run that followed skipped it | a dry run marks no stage — running, done or failed — records no profile and files nothing, with `--tool` as without. The CLI's help said of `--tool` that it "counts as done"; it does not, and the help says so |
| **`httpx -fr` followed every redirect silently**: to the https of a site already probed on http (two live hosts for one), and it would have followed one out of the scope. The API host a front end redirects to was never recorded, so no stage looked at it | httpx runs without `-fr`. A 3xx is stored as a `redirect` with where it points. arsenal follows it itself, to that address only, at most three in a row and each address once: one the scope covers is asked and becomes a live host of its own; one it does not cover is not requested, and is named in the console and in the report's *Redirects* table |
| **nuclei's count read 33.2 and 36.0 requests a second under a ceiling of 30.** It is not what was sent | nothing to hold down: the limiter holds the average of a run (measured below). The count is nuclei's own, and above the wire; the scan's line now says `by nuclei's count` |
| **One malformed address crashed the scope guard** (`Invalid IPv6 URL`) and ended the passive stage after waymore's 11 minutes | the exception is one dropped address |

**The crawler, on 13 Dec.** `honda-standard` is scoped to five hosts. Its katana output
holds 2,170 addresses: 505 on the five, **1,538 on 26 other hosts of the domain** (1,037 on
one of them), and 127 on 63 hosts of others. The last were listed by the headless crawl and
not requested — a lab showed that afterwards. The 1,538 are within katana's own scope, the
root domain, where what it finds it navigates to: inside the programme's scope, outside the
engagement's. It most likely explains the 1,800 s the crawl ran for (section 5.4).

**nuclei's rate, measured on the wire.** Local servers only, nuclei's default concurrency —
as arsenal runs it. `-rl 30` in the first five runs (105–115 s of sending in the first three,
about 75 s in the next two), `-rl 60` in the last.

| Templates | Target | On the wire | The busiest ten seconds | nuclei's own line | Received / counted |
| --- | --- | --- | --- | --- | --- |
| `standard` | HTTPS, answers in 250 ms | 28.8 a second | 33.2 a second | 34 a second, 3,979 requests | 3,329 / 3,979 = 0.84 |
| `deep` | HTTPS, answers in 250 ms | 26.2 | 28.9 | 42, 4,489 | 2,833 / 4,489 = 0.63 |
| `deep` | plain HTTP, no delay | 26.1 | 29.1 | 42, 4,496 | 2,833 / 4,496 = 0.63 |
| `quick` | plain HTTP; HTTPS | 28.3; 27.7 | not measured | 33; 31 | 2,190 / 2,501; 2,075 / 2,374 |
| 4,000 simple templates | plain HTTP and HTTPS, answers in 200 ms | 30.3–30.5 | not measured | 30 | 1.03–1.06 |
| `quick` | plain HTTP, the lab run of section 5.5 | 53 | 64.7 | 5,516 requests | about 5,050 / 5,516 = 0.92 |

So the ceiling is held as an average, and by one ten-second window it was not: 33.2 under
`standard` at 30, 64.7 at 60 in the lab run. An average allows a window above it, and one
came. **For a programme that counts every second, set the engagement's `rate_limit` below the
programme's limit.** The count in `— N error(s) on M request(s)` is good for what it was
added for, the share that failed; it is not a number of requests to divide by the time.

**How it was checked.** 297 tests, against throwaway local servers where a tool is involved;
and once through the real `arsenal run`, every stage, on a lab built for the purpose
(section 5.5). On the engagements of 13 Dec, with no traffic to the target (section 5.4): dry
runs with `--force` change nothing in the stores or the reports, and name 19 and 18 templates
left out; `honda-deep`'s candidate lists and Burp feed hold one host's addresses; the key is
in neither store nor report.

**Changed by hand in those engagements, with the new code.** Four rows in which an earlier
version stored an extracted value as it came are redacted; the four reports are written again;
one finding matched outside the scope is dropped from `honda-deep`'s store.

**What is not claimed.** None of it had run on a real site when it was released: the one
run of all of it together was on a lab made for it. Its crawl and scan have since
(section 5.6). What the headless browser does on its own is not held (section 7).
A template that leaves the target is found by reading its text. Of the other groups of
section 7.1, one is fixed since, in the working tree (section 4.6), and two are open.

### 4.6 Found on 13 Dec, fixed since v1.5.1 — in the working tree, not released (14–15 Dec)

The first group of section 7.1, *what a tool said and arsenal repeated*. Fixed in the
working tree; none of it is in a release, and **none of it has run against a real target**.

| Problem | Fix |
| --- | --- |
| **A CDN refused a tool, and it read as "nothing found"** (section 3). ffuf asked for 4,751 paths on each of four hosts, and its own calibration turned each answer into no answer: `✓ ffuf (+0 paths)` after 279–324 s | before a fuzzer is given its wordlist, **one request for the front page with the fuzzer's own client** (`refusal_check` in `tools.yaml`: ffuf with a one-empty-line list, `-se -mc all` and no calibration; feroxbuster with a one-word list, `--depth 1 --dont-filter`). Answered with what is not served — not a 2xx and not a 3xx — where httpx was not, the fuzzer is not run on that host: `ffuf: not run on <host>: the target answers its request for the front page with 403, where httpx was answered 200. Every path would read the same, and ffuf's own calibration would report it as 0 paths found`. A dry run makes no request. An answer from an earlier run is not read again — feroxbuster appends to a file that is there, so the file goes first |
| **A name on a CDN was port-scanned, and nmap ran on the CDN's address.** naabu's `-exclude-cdn` goes by address ranges and did not know an Akamai edge; nmap then ran `-sV -sC` on the edges of three of the five names an engagement was scoped to | **a name whose CNAME chain ends in a CDN's domain is not port-scanned.** dnsx's records in the store say which they are (against a list of CDN suffixes, `_CDN` in `pipeline.py`), and a name that shares one of their addresses goes with them. naabu is not given them; nmap leaves out every port on those addresses, also those an earlier run stored; httpx still asks the names for web pages, on 80 and 443 or on the ports in `scope.yaml`: `naabu: 3 name(s) served through a CDN — their address is the CDN's, not the target's — are not port-scanned, and nmap is not run on them: …` |
| **A tool's legend read as an error.** dnsReaper prints `[ . = success, + = non-existent domain, x = error (likely rate-limiting)]` on every run: `⚠ dnsreaper: no output` on two profiles | a line that explains a notation is not a failure (`_LEGEND`) |
| **gau wrote nothing in 233 s and said nothing** — an hour after 181 s had brought 46,702 addresses, and exactly like a domain with nothing archived | gau runs with `--verbose` and **names each of its sources that did not answer** on its line (`source_failed` in `tools.yaml`): `✓ gau (62.9s, nothing found; 1 source did not answer: alienvault)`. And a source that has stored addresses in the engagement before and then writes nothing is a warning (`expect_output_once_found`, on gau, waymore and urlfinder): `⚠ gau: wrote nothing in 233.3s, and 46,702 address(es) of this engagement were gau's on an earlier run: it may have been refused by its sources`. **On a first run it is still `nothing found`**, as it would have been on 13 Dec; what is new there is the line and gau's own log in `activity.log` |
| **gau was asked for the apex only** — no `--subs`, so it never looked at the names subfinder found | `--subs`. What it brings is scope-filtered like every other source's |
| **A target was declared down by addresses that were never right.** `https://host:80/…` cannot be fetched, and its SSL error counted as a closed port: `[crawl] STOPPED: … no longer accepts connections`, with nothing wrong with the host | an address whose port does not match its scheme is left out before any request — the crawl's script list, the JS analysis — and the count is said. Three addresses in a row that cannot be fetched end the stage only if the host itself has stopped answering; otherwise `3 address(es) in a row could not be fetched, but host still accepts connections: going on` |

**How it was checked.** 319 tests, against throwaway local servers: the refusal check with
the real ffuf and the real feroxbuster against a server that answers 403 to one client and
200 to everybody else — one request from the refused one, which is then not run on its list;
the real gau through arsenal's runner on a name that is not archived. The CDN rule as a dry
run, on a copy of the `standard` engagement of 13 Dec, with no traffic to the target: of 5
names that resolved, 3 behind Akamai, 2 are given to naabu, and of the 10 ports an earlier
run stored, 8 are on the CDN's addresses and are left out of nmap and of the httpx list. The
store is unchanged by the dry run, and the copy was removed.

**What is not claimed.** None of it has run against a real target. The refusal check sees a
refusal that is there from the first request; one that comes after a hundred is not seen. A
name on a CDN is known by its CNAME chain, and an apex name cannot have one: it is
recognised only when it shares an address with a name that has. The list of CDNs is a
constant, and a CDN not on it is not recognised. What gau's sources say on a run that is
refused has not been seen: on 13 Dec gau did not say, and since then it has run only on
names with nothing archived.

### 4.7 Added on 19 Dec 2026 — the `surface` stage; wpscan and graphw00f removed

A `surface` stage now sits after `passive` and before `active`: Shodan, Censys, Google
dorks and GitHub code search, as built-in steps that query third parties and send no
traffic to the target. Keys are optional, in `~/.config/arsenal/keys.yaml` (or
`ARSENAL_KEYS`); `arsenal doctor` reports which are present, never their values. The
dork query list is written to `recon/dorks.txt` even without a search key; with keys
the result URLs inside the scope are stored. Responses are cached under
`recon/surface/cache/` so a later run does not spend the same API credits.

The scope rule is unchanged. A hostname from a provider is checked like any other; a
service/port is stored only when the scope already covers the address (a listed CIDR,
the target address, or an address arsenal resolved itself), and no third-party
attribution registers an address. GitHub code hits store the repository and path, not
the matched fragment.

**Censys uses the Platform API**, authenticated with a Personal Access Token
(`Authorization: Bearer`); search requires an `organization_id`. Without one the
provider is skipped (the endpoint returned 403 on 19 Dec). The old API ID/secret remains
a legacy fallback. The Platform search query uses `host.dns.names` and `host.ip`, and
its hits are read from `host_v1.resource`.

`graphw00f` and `wpscan` were removed from `config/tools.yaml` and the discover stage:
neither had a parser, neither was validated on real data, and both are not to be used
again.

**How it was checked.** 369 tests, including 18 for `surface` against a local API
double and one for its report section: scope filtering of names and addresses,
Basic/Bearer auth headers, cache reuse, dry-run silence, missing keys, and that an API
error never echoes the key. **Not claimed at the time:** no real provider had been
queried; request shapes and response fields came from documentation. Section 5.7
records the first real Shodan and GitHub run.

### 4.8 Added on 19 Dec 2026 — scheduler foundation; discover in parallel; API budgets

A dependency-aware scheduler (`arsenal/scheduler.py`) now runs the per-host work of
content discovery. It runs one task per live host, at most `workers` at once (the
profile's `workers`, overridden by `--workers`), never two tasks for the same host,
records task starts/finishes in the store's new `tasks` and `events` tables, and stops
starting new tasks when one fails. A task that raises (a target that stopped answering)
sets the stage's cancel signal; the other tasks check it before their next tool. A dry
run writes no task rows. Stage-level resume is unchanged.

Each worker gets an equal share of the engagement's rate ceiling through a thread-local
rate override (`rate // workers`), so parallel hosts do not multiply traffic; one host
keeps the full ceiling. The profile's `workers` are 4 for quick and standard, 2 for deep
and 1 for stealth.

The surface providers now also throttle and budget their API calls: Shodan one request
a second, Censys 25 a second, GitHub code search one every six seconds; each provider
has a per-run query budget from `limits` in keys.yaml. Censys `tier` supplies a
conservative default (free and starter 5, search 20, core 50) and caps an explicit
budget. A cached answer does not use the budget.

**How it was checked.** 369 tests, including 12 added here: scheduler dependencies, real
concurrency, a per-host lane, a failed task stopping new work, cycle refusal, the
task/event ledger, a failed task recorded, Shodan query budget, Censys tier/limits, and
parallel discover splitting the rate on a dry run, plus two from the 19 Dec run: a
Censys PAT without an organization_id is skipped, and repeated provider matches are
counted once. **Not claimed:** parallel discover
had not run on a real engagement with two or more live hosts when this batch was
written (section 5.8 records the bounded run); mid-run cancellation is still tested
only against throwaway hosts. The tier/limits are conservative per-run caps, not a
model of a Censys credit balance.

### 4.9 Added on 19 Dec 2026 — capability registry, approval queue, GitHub filter

`arsenal/capabilities.py` registers every pipeline tool with its stage, risk tier and
approval rule, and adds `validate.sqli` — SQLMap detection only — outside the
automatic pipeline with risk `intrusive` and approval required. `arsenal capabilities`
lists the registry.

The approval queue (`approvals` table) stores a request's task id, capability,
target, params, risk, command, status and evidence. `arsenal request` validates the
target against the scope, records the command and runs nothing. `arsenal approvals`
lists requests. `arsenal approve` checks the scope again, runs one capability
through the Runner, writes the command, stdout, stderr and result under
`evidence/<task-id>/`, and records the task. `arsenal reject` records a rejection.
The agent layer will call the request path; a person still runs approve. The Runner
can now capture a capability's whole output for that evidence.

GitHub code search now skips privacy, dataset and documentation paths and prunes
such rows written by an earlier run; repeated hits count once.

**How it was checked.** 369 tests, including 7 here: capability registry, request
validation, approval execution, failure recording, rejection, a scope narrowed
between request and approval, and the Runner's capture. **Not claimed:** SQLMap has
not run through the approval queue; its command and output shapes are untested
against a real target, and only one validation capability exists.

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

### 5.4 The three profiles that had never run (13 Dec 2026)

A production domain behind a CDN, under a private bug-bounty programme Krunal works on. The
engagements are `honda-survey`, `honda-stealth`, `honda-standard` and `honda-deep`. This
section keeps to what the tool did; what it found on the target is in those folders, and is
the programme's business rather than this repo's.

**How the five hosts were chosen.** The survey resolved 3,982 names of the domain. 24 public
sites were asked once each. All sit behind Akamai; nineteen of the 24 answer httpx with 403,
and four of the five below answer every request from ffuf's client with 403. Five answered
200 to each tool's own identity — `marine`, `engines`, `corporate`, `motocompacto` and
`aichat` (`*.honda.com`) — and every engagement below is scoped to those five names (`deep`:
to `aichat` alone, the one host on which every tool gets through). `rate_limit: 30`
everywhere, the programme's own limit being unknown. Krunal's choice for this target: **no
default-login attempt**, so nuclei ran on a copy of the templates with `http/default-logins`
emptied — which needs both `NUCLEI_TEMPLATES_DIR` (nuclei's) and `NUCLEI_TEMPLATES_DIRECTORY`
(arsenal's) set to it. **Without them, a scan stage on these engagements runs the
default-login templates.**

What was done by hand, because v1.5.0 could not. Four of the five are fixed in v1.5.1
(section 4.5), the fifth since, in the working tree (section 4.6):

| Why | By hand |
| --- | --- |
| The dry run had marked the passive stage `done`, so the real run skipped it | the stage run with `--force` |
| One malformed archived address (`http://http[[www.…/robots.txt`) crashed the passive stage after waymore's 11 minutes | waymore's output filed without that line, with `Engagement.ingest('waymore', …)`: 1,282,675 dropped, 5,199 kept, 2 min 21 s |
| `http://` and `https://` of one site stored as two live hosts: 10 for 5 sites | the `http://` rows dropped with `store.rewrite` |
| Archived addresses with a port that does not match their scheme (`https://host:80/…`) stopped the crawl: `no longer accepts connections` | 67 dropped; the four JS passes then run with `--tool`. **Fixed since, in the working tree** (section 4.6) |
| The `deep` engagement's crawl listed the scripts of four hosts it is not scoped to | 5,132 of its 5,153 stored URLs dropped during nuclei's run, before dalfox built its targets |

**`stealth`** — the passive sources and httpx; no port scan, no fuzzer, no scanner.

| Stage | Outcome |
| --- | --- |
| passive | 3 min 21 s. asnmap 2.5 s, +1 CIDR. subfinder 99 s, +5 names (3,883 out of scope dropped). theHarvester 115 s, +8 (2,308 dropped). amass 11 s, +0. urlfinder 31 s, 1,768 dropped. gau 181 s, 46,702 dropped. waymore 185 s, 83,515 dropped. dnsReaper: nothing to take over, **reported as a tool problem** |
| active | 21 s. alterx, dnsx, httpx: 5 live hosts |

**`standard`** — `common.txt` (4,751 words) in place of the profile's 63,088, and `ports:
[80, 443]`, both in `scope.yaml`: naabu's `-exclude-cdn` does not know Akamai's edge and had
started a 1,000-port scan of an address that other sites share.

| Stage | Outcome |
| --- | --- |
| passive | 13 min 38 s, ended by the crash above. gau 233 s: **wrote nothing and said nothing** (181 s and 46,702 URLs an hour before, on `stealth`). waymore 643 s: 1.29 million addresses for the domain, 5,199 of them the five hosts' |
| active | 2 min 5 s. puredns 33 s, dnsx 7 s, naabu 13 s (10 open ports), nmap 4 runs of 14–18 s, httpx 6 s: **10 live hosts** — the five sites twice |
| crawl | 35 min. **katana hit its 1,800 s ceiling**: 505 URLs kept and 1,665 links dropped — 1,538 of them on 26 other hosts of the domain, which the crawler had gone to (section 4.5) — from the 5 hosts and 300 known endpoints. 197 script addresses: 56 answer 404, 125 on disk. The stage stopped on a false "no longer accepts connections". The four JS passes then, by hand, 23 s: jsluice +74 URLs, jsluice-strings +23 endpoints, jsluice-methods +13, jsluice-secrets 0 |
| discover | 51 min 48 s. ffuf 163 s on `aichat` (+2) and 279–324 s on each of the other four: **+0 on all four, because Akamai refused it and its own calibration hid that** (section 3). feroxbuster reached the application: +7 on `aichat` (links it extracted from pages), +0 on the other four. arjun: 45 runs on 45 URLs, 0 parameters. wafw00f: Kona SiteDefender ×4, an AWS load balancer. **tlsx: 5 TLS records — the first real output its parser has read.** 0 listings among 200 paths |
| scan | nuclei's first run was stopped by mistake at 14% (6,318 requests, 3 findings: a `curl` with nuclei's User-Agent was refused, and that was taken for nuclei's own result). Run again in full: **23 min, 45,882 requests by nuclei's count, 81 findings — 69 info, 12 tech, 0 vuln — and 532 failed requests (1.2%)**. dalfox 201 s on 119 endpoints, 0 XSS |

**`deep`** on `aichat` alone — `raft-small-directories` (20,115 words) in place of the
profile's 119,600, for a first run on a production target.

| Stage | Outcome |
| --- | --- |
| active | 47 s. 1 live host, ports 80 and 443 |
| crawl | 2 min. katana 23.5 s, +6 URLs. jsluice +13 URLs, jsluice-strings +3, jsluice-methods +1, secrets 0 — but the crawl asked for 171 script addresses, and 103 of the 104 in its script list belong to the four other hosts (section 4.5) |
| discover | 23 min 14 s. ffuf 675 s: 0 paths. feroxbuster 683 s, 20,125 requests: +1, and that the site root's own redirect. The one answer that was not a 404 was S3's "no longer supports SOAP" notice on `/soap`. **Four times the words of `standard`, and nothing it had not already found**; what the store holds for the host came from the crawl, not from the fuzzing |
| scan | 9 min 19 s. nuclei with the deep set (10,539 template files): 559 s, 20,147 requests by nuclei's count, **16 findings — 11 info, 5 tech, 0 vuln — 53 failed requests (0.3%)**. Against `standard` on the same host it added one template's result, and that one is not the target's (section 4.5). dalfox: `no parameterised endpoints to test` — the host has none, so **the deep profile's dalfox step was not exercised** |

**Since then, with the changed code and no traffic to the target** (section 4.5). Four rows in
which an earlier version stored an extracted value as it came are redacted in the stores of
`honda-standard` and `honda-deep`, and the four reports are written again. One finding matched
outside the scope is dropped from `honda-deep`'s store. Dry runs with `--force` — crawl,
discover and scan on `honda-deep`, scan on `honda-standard` — change nothing in the stores or
the reports, and name 19 and 18 templates that are not run. `honda-deep`'s candidate lists and
Burp feed hold one host's addresses, 10 URLs.

**What was sent.** About 165,000 requests to the target — an estimate, since most of it is
counted where a tool counts. The fuzzers about 24,000 each under `standard` and 20,115 +
20,125 under `deep`: 29.8 and 29.5 requests a second, under the ceiling of 30. nuclei counted
52,200 and 20,147. **The first record took that for the rate — 33.2 and 36.0 — and it is not
what was sent**: its counter reads above the wire, and by what a local server received with
the same templates it was about 43,700 requests under `standard` and about 12,700 under `deep`
(section 4.5). katana's and arjun's are estimates.

**What was left on disk.** `out_of_scope.log` is 334 MB in `honda-standard` and 173 MB in
`honda-deep`: one line per dropped address, 1.29 million of them for one waymore run.
`honda-deep/recon/js/` holds 100 script files that belong to the four other hosts.

### 5.5 The v1.5.1 lab run (13 Dec 2026)

The code released as v1.5.1, run once through the real `arsenal run`, every stage, on a lab
built for it: four listeners on 127.0.0.1, and nothing leaves the machine. Engagement
`lab151`, scoped to the address, `ports: [18081, 18082]`, `rate_limit: 60`, a 312-word list,
profile `quick`. 174 s, exit code 0.

| What the lab was | What the run did |
| --- | --- |
| A dry run of the fresh engagement first | nothing stored, no stage marked. (On 13 Dec a dry run had marked the `stealth` engagement's passive stage done) |
| Port 18081: its root answers 301 to a site on port 18083 — a port in no list, never probed | `httpx: following 1 redirect(s) the scope allows`, then `+1 live web host(s) behind redirects`. It is the engagement's one live host, and crawl, discovery and scan all worked on it |
| Port 18082: its root answers 302 to `http://localhost:18084`, an address the scope does not cover | `httpx: http://127.0.0.1:18082 redirects to http://localhost:18084, which the scope does not cover: not followed. Add it to scope.yaml if the programme allows it`. In this run the line came twice, once per round of following; said once since, and a test holds it. The report's *Redirects* table: `no: outside the scope`. **The active stage did not request that address** |
| The site: a page, a script, API paths, `/metrics`, a `/.git/config`, a parameter that reflects what it is given, and a `/vendor` that answers 302 to the same out-of-scope address | crawl: katana 37.5 s, +8 URLs (1 dropped: a link straight to that address); four JS passes: +3 URLs, +3 endpoints, +2 with a method. Discovery: ffuf +6, feroxbuster +8, arjun 1 parameter. Scan: 17 templates left out; nuclei 97.3 s, 12 findings — 1 medium (`Git Configuration - Detect`), 1 tech, 10 info — 135 errors on 5,516 requests by nuclei's count; dalfox +1 XSS. The report's *Look at these first*: the Git configuration, the XSS, `.git/config (200)` and `/metrics (200)` |
| **What the lab showed that is not held** | the headless crawl requested the out-of-scope address once, 38 s into the run: its browser followed the `/vendor` redirect. The direct link to that address it listed, and did not request. On the same lab, by hand: none of katana's scope options, nor `-dr`, stops that in headless mode; `-dr` does in plain mode (section 7) |

**On the wire**, every request to each listener counted: 5,960 reached the site, about 5,050
of them in nuclei's 95 s — 53 a second under a limit of 60, with one ten-second window of 647
(section 4.5). The fuzzers and the crawler stayed well under.

**Also seen:** a dry run of an engagement where nothing has run yet prints `FAILED` for every
stage after the first, because there is nothing to show (section 7.1).

The engagement and the lab were removed afterwards.

### 5.6 v1.5.1 on Juice Shop (14 Dec 2026)

The released code — a checkout of the tag, not the working tree — on the engagement of
section 5.2, whose folder was backed up first (section 2). Two stages: crawl, whose options
v1.5.1 changed, and scan, to see that a stage that had run under v1.5.0 still does. Profile
`quick`, rate ceiling 30. Juice Shop answered 200 before and after each. Passive, active and
discover were not run: the target is a private address (passive is skipped for it), its
active stage had nothing new to find, and its discover stage is the one under which the
application restarted on 5 Dec (section 5.2).

| Stage | Outcome |
| --- | --- |
| crawl | **katana ran to its 1,800 s ceiling**: `⚠ katana: timed out after 1800s (partial output kept)`, +220 addresses from 1 live host and 69 known endpoints (8 dropped by the scope). What it found is on the one host: the scope held. Then 60 scripts fetched (7 already on disk) and the four JS passes: jsluice +19 URLs (87 out-of-scope dropped), jsluice-strings **+61 endpoints**, jsluice-methods **+26 with their method**, jsluice-secrets 0. The store: 270 URLs, 26 endpoints |
| scan | nuclei: 17 templates of the `quick` set not run — they send a request to another host. 185.2 s, **13 findings on one host: 1 vuln (medium), 9 info, 3 tech — the same 13 as on 11 Dec** (section 5.3) — and 8 errors on 5,517 requests by nuclei's count. dalfox: 21.4 s, 0 XSS on 7 endpoints. `arsenal run` exited 0 |

**The crawler's options are not what makes it slow.** By hand, on the same 69 starting
addresses, at the same depth and rate, 150 s each: with the options arsenal ran before
v1.5.1 (katana's own scope, the root domain) and with those of v1.5.1 (`-fs fqdn -dr`).

| Options | Addresses in 150 s | On the host | Elsewhere (listed, not requested) |
| --- | --- | --- | --- |
| before v1.5.1 | 257 | 249 | 8 |
| v1.5.1 | 240 | 232 | 8 |

196 in both. Neither had finished in 150 s — the real run was still going at 1,800 — and in
that time the two found about the same. So keeping the crawler to its hosts changes nothing
that shows on a single-page app: the 1,800 s come from **the 69 addresses it starts from**,
each one a page load in a headless browser of a single-page app, and not from where it is
allowed to go. The fix is fewer and better starting addresses (section 7.1). It is not in
this batch.

### 5.7 First real surface run — two Honda and two Tesla subdomains (19 Dec 2026)

Two fresh engagements. The first run was stages 1 and 2 only; section 5.8 records
the later active and discover runs on the same two engagements:

- `honda-stage12`: `domain: honda.com`, scope `aichat.honda.com` and
  `marine.honda.com` (both from the existing Honda engagement)
- `tesla-stage12`: `domain: tesla.com`, scope `www.tesla.com` and `ir.tesla.com`

Profile `quick`, rate ceiling 30, no active traffic. Real Shodan and GitHub keys were
used; Censys had no organization_id and the Google dork list had no search key.

| | Honda | Tesla |
| --- | --- | --- |
| passive | 2 subdomains, 1 CIDR: subfinder +2 (3,961 out of scope), theHarvester +3 (1,945 dropped), amass +0, gau 0 (wayback did not answer), waymore 0, urlfinder 0 (20,486 dropped), dnsreaper 0 | 2 subdomains, 7 URLs, 3 CIDRs: subfinder +2 (1,432 dropped), theHarvester +9 (742 dropped), amass +0, gau 0 (wayback did not answer), waymore **timed out at 300 s**, urlfinder 0, dnsreaper 0 |
| surface | Shodan +2 names (421 unique results outside the scope); GitHub 52 hits, all data/doc paths (0 kept after filtering); 22 dork queries written; Censys skipped; Google not run | Shodan +1 name (212 outside); GitHub 271 hits: 88 kept, 183 data/doc paths skipped; 22 dork queries written; Censys skipped; Google not run |
| candidates | none | params 2, SSRF 2, redirect 1, XSS 1 |

- **Shodan returned no services** for either brand: the addresses it named are outside
  the engagement — no CIDR is listed and the active stage has not run to resolve the
  names. The hostnames were in scope; the addresses were not.
- **Censys Platform search returned 403 without an organization_id.** Censys is now
  skipped with that reason instead of being reported as a tool problem.
- **Duplicate matches across queries were counted more than once in the log** (Shodan
  +200 names for 2 stored; GitHub +66 hits for 52 stored). The store had already
  deduplicated; the count now deduplicates too. A rerun from the cached responses gave
  the numbers above.
- **GitHub code search on an exact subdomain returned mostly unrelated public data.**
  Privacy-policy, dataset and documentation paths are now skipped, and old rows of
  that kind are pruned: Honda's 52 were all skipped; Tesla kept 88 of 271.
- `arsenal run` exited 0 for both after those fixes; 369 tests.

### 5.8 Parallel discover on the two test engagements (19 Dec 2026)

To exercise the scheduler on real hosts, both test scopes were limited to ports
80/443 and to a nine-word wordlist, then the active stage was run with only
`dnsx`, `naabu` and `httpx`, and discover with `--workers 2`.

| | Honda | Tesla |
| --- | --- | --- |
| active | dnsx +4 records/IPs; both names are behind Akamai (akamaiedge.net), so naabu skipped them; httpx +4 live hosts, then one in-scope redirect (`aichat.honda.com/index.html`) | dnsx +4 records/IPs; both names are behind Akamai; naabu skipped; httpx +4 live hosts, HTTP and HTTPS for each name |
| discover | 2 live hosts, 2 workers, 15/s each. ffuf refused on `marine.honda.com` (403) and +0 on `aichat`; feroxbuster +1 and +183; arjun 0; tlsx +2 TLS records; no listing among 76 paths | 4 live hosts, 2 workers, 15/s each. ffuf +0 on both; feroxbuster +63 and +38 on `ir.tesla.com`; arjun 0 on 3 URLs; tlsx +4 TLS records; no listing among 59 paths |
| task ledger | 2 discover tasks, both `done` | 4 discover tasks, all `done` |
| new candidates | upload 18, admin 2 | upload 7, admin 1 |

The worker log line read `discover: 2 host(s), 2 worker(s), 15/s each` for Honda and
`discover: 4 host(s), 2 worker(s), 15/s each` for Tesla. Every ffuf, feroxbuster and
arjun command in `activity.log` carried 15 a second; the scheduler had split the
30/s ceiling. No host stopped answering during the run, so cancellation on a
mid-run target-down was not exercised on a real host.

This was bounded on purpose: a nine-word list, two ports, a partial active run and
no nmap service detection. It shows the parallel path on real hosts, not what
content discovery would find with a real wordlist.

---

## 6. Current progress

- [x] Checklist doc, Excel tracker, WSL toolchain
- [x] Git repo, tags v1.1.0 → v1.5.1; 297 tests at the tag, 369 in the working tree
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
- [x] A complete feroxbuster run on a target: at depth 2 on five hosts and at depth 4 on one
  (13 Dec) — at depth 4 without recursion, nothing having been found to recurse into
- [x] `standard`, `deep` and `stealth` on a target: once each, on five hosts of one production
  domain (13 Dec, section 5.4); `deep` on one host, its dalfox step not exercised
- [ ] tlsx's pin (`validated_with`), now that its parser has read real output
- [x] **v1.5.1**: the scope-and-safety half of what the 13 Dec runs found open, and the
  crawler's own scope (section 4.5) — run once through every stage on a lab (section 5.5)
- [x] **v1.5.1's crawl and scan on a real site** (Juice Shop, 14 Dec, section 5.6): the scan
  as on 11 Dec; the crawl to its ceiling, and the cause found — the starting addresses
- [ ] **v1.5.1's passive, active and discover stages on a real site.** On the first such run,
  look first at the redirect following and at the fuzzers' one request for the front page
- [x] **What a tool reports** — the first group of what the 13 Dec runs found open (section
  4.6), in the working tree since 14 Dec: **not released, and not run on a real target**
- [x] **The `surface` stage** — Shodan, Censys, Google dorks, GitHub code search (section
  4.7), working tree since 19 Dec; tests against local API doubles, and first real
  Shodan/GitHub run 19 Dec (section 5.7); Censys skipped, Google dorks not executed
- [x] Removed `wpscan` and `graphw00f` (19 Dec): no parser, never validated, not wanted
- [x] **Scheduler foundation** — dependency-aware tasks, per-host lanes, task/event
  ledger, `discover` parallel across hosts with the rate ceiling split, `--workers`
  (section 4.8); a real two-worker run on Honda/Tesla (section 5.8), bounded to
  ports 80/443 and a nine-word list
- [x] Surface API throttles and per-run query budgets, Censys `tier` cap (section 4.8)
- [x] **First real surface run** (19 Dec, section 5.7): Shodan and GitHub keys on four
  scoped Honda/Tesla subdomains; Censys skipped without an organization_id, Google
  dorks not executed
- [x] Censys without an organization_id is skipped, and duplicate provider matches are
  counted once — both found by that run; tests now 369
- [x] **Capability registry and approval queue** (section 4.9): `validate.sqli`
  request/approve/reject, scope rechecked at approval, evidence captured; tests,
  **SQLMap has not run through it**
- [x] GitHub code search skips data/doc paths and prunes old noise rows (section 4.9)
- [x] **Parallel discover on real hosts** (section 5.8): 2 Honda and 4 Tesla live
  hosts, two workers, 15/s each
- [ ] The headless crawl stays as it is (decided 14 Dec): what it loads is not held to the
  scope (section 7), and it does not finish on a single-page app (section 5.6)
- [ ] Time and volume, and noise — the other two groups of section 7.1. A fixes release comes
  before v1.6

---

## 7. Known limitations, and what is not verified yet

Read this before trusting a "0 findings" or an empty list.

- **Each profile has run once.** `quick` on two lab targets; `stealth`, `standard` and `deep`
  once each, on 13 Dec, on five hosts of one production domain — all behind one CDN, all
  classic or static sites (section 5.4). `deep` ran on one host that has no parameterised
  endpoint, so its dalfox step was not exercised, and its fuzzers never recursed.
- **v1.5.1 has run on a lab, and two of its stages on one real site.** Crawl and scan ran on
  Juice Shop (section 5.6); **its passive, active and discover stages have not run on a real
  site since the release** — the redirect following among them: it is the one that sends a
  request the earlier code did not, one more to an address a redirect names, in scope, that
  was not live before. **What has changed since (section 4.6) has not run against a real
  target at all**: 369 tests, the real ffuf and feroxbuster against a throwaway server, and a
  dry run on a copy of an engagement. On the next real run, look first at the redirect
  following and at the fuzzers' one request for the front page.
- **The `surface` stage has one real run: Shodan and GitHub on four Honda/Tesla
  subdomains (section 5.7).** Censys was skipped without an organization_id and the
  Google dorks were not executed; their live response shapes have not been seen. A name
  or address it stores is a lead; the scope check is still arsenal's, not the provider's.
- **Parallel discover has run on real hosts, but only bounded.** On 19 Dec two Honda and
  four Tesla live hosts ran with two workers at 15/s each (section 5.8). The scopes were
  limited to ports 80/443 and a nine-word list, the active stage was partial, and no
  target went down mid-run: a full fuzz and mid-run cancellation are still unverified.
- **The approval queue's first capability has not run.** `validate.sqli` is held by tests
  with a mocked Runner; SQLMap itself, its command and its output have not run through
  the approval path. The capability registry and approval queue are not an agent: the
  planner is still to be built.
- **The headless crawl is a browser, and is not held to the scope in what it loads.** arsenal
  gives it the live hosts only, and since v1.5.1 it navigates nowhere else: its scope is each
  host's own name. But a page's own references are requested wherever they live — a script, a
  font, an embed on another host — and a redirect from an in-scope page is followed to
  wherever it leads. That is what any visitor's browser does, and katana has no option
  against it in headless mode: `-dr` holds in plain mode only, and neither it nor the scope
  options changed it on the lab. arsenal cannot see those requests — katana lists an address
  outside its scope without saying it was requested, and says nothing of a redirect followed.
  On the lab it was one request, to the address a page redirected to. Holding it would take
  a filtering proxy in front of the browser. **Decided on 14 Dec: the crawl stays as it is**
  (ROADMAP).
- **The headless crawl does not finish on a single-page app.** On Juice Shop it ran to its
  1,800 s ceiling while kept to its one host. Its options are not the cause — with the old
  ones it found about the same in the same time — the 69 addresses it starts from are, each a
  page load in a headless browser (section 5.6). Until the starting addresses are fewer,
  expect the ceiling and `1 tool problem(s)` on such a target; what the crawl stores is what
  it had found by then.
- **A name on a CDN is known by its CNAME chain** (section 4.6). An apex name cannot have one,
  and is recognised only when it shares an address with a name that has. The list of CDNs is a
  constant (`_CDN` in `pipeline.py`), and a CDN not on it is port-scanned as before. httpx's
  own `-cdn` named none on 13 Dec, not even three names known to be behind Akamai, and is not
  used. What the rule has been checked on is a dry run of a copy of an engagement of 13 Dec.
- **A fuzzer is not run on a host that refuses it on the front page** (section 4.6). The
  check is one request: a refusal that comes after a hundred is not seen, and the fuzzer then
  runs its list as before.
- **`rate_limit` is held as an average, not in every second.** nuclei's limiter under `-rl 30`
  gave 26–29 a second on the wire in three local runs, and one ten-second window of 33.2; at
  60, in the lab run, 53 a second and a window of 647 (section 4.5). The other tools' limiters
  have not been measured on the wire beyond that run: what is known of them is their own count
  over the time they took.
- **A template that leaves the target is found by reading its text**: a host written out in it
  (`@Host:`, an absolute `path:`). A template that assembles a host at run time from something
  the target answered is not seen. What a finding extracts is redacted by its shape; a value
  that does not look like a key is stored as it is. And `recon/nuclei.out` is the tool's own
  file: it holds what nuclei wrote, and is not rewritten.
- **nuclei is not a test for SQL injection, SSRF or access control.** With the quick set it found
  the Prometheus metrics on Juice Shop (medium) and eight missing headers, where automatic mode
  found nothing. testasp.vulnweb.com has not had its scan stage re-run under v1.5. On 13 Dec the
  `standard` set found 81 items on five production hosts and not one `vuln`: 69 info, 12 tech.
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
- **Not exercised on real data:** trufflehog (no `github_org` was set). dnsReaper has
  run only on names with nothing to take over; the shape of a finding comes from an unclaimed
  address made up for the purpose. tlsx's parser read real TLS output for the first time on
  13 Dec (5 records); one run does not set its pin.
- **`arsenal burp` has not reached a real Burp from WSL.** The feed code has run against a real
  Burp — from Windows, on a copy of the engagement: 80 of 80 fed, 0 failed (section 5.3). From
  WSL it depends on Burp's listener being bound to more than loopback. `arsenal triage` has only
  been seen refusing.
- **A lab application restarted under content discovery** at up to 100 req/s with 40 parallel
  connections (section 5.2). The cause was not visible from WSL. The fuzzers now stop when the
  target stops answering; on a target that matters, start from a lower `rate_limit`.
- **The store keeps junk URLs.** The candidate lists and the Burp feed filter them.
- **Tools update, and a version check is only as good as its pins.** `arsenal doctor` compares
  what is installed with `validated_with`. tlsx has no pin because it had not run on real output;
  it has read real output since (13 Dec), and its pin is still to be set. dnsReaper prints no
  version at all.

### 7.1 Found on 13 Dec, and open

The scope-and-safety rows that stood here are fixed (section 4.5), and so is the first
group, *what a tool said and arsenal repeated* (section 4.6, in the working tree). What
follows is open, in the order proposed for a fixes release.

**Time and volume**

| Problem | Seen on 13 Dec | Proposed |
| --- | --- | --- |
| **The store commits after every row** (`arsenal/store.py`): about 48 rows a second | by hand, 1.29 million dropped and 5,199 kept took 2 min 21 s; the stage itself had crashed first | one transaction per ingest |
| **Archived addresses are kept as they come.** Nothing is chosen before the store: 1.29 million for one domain, 5,199 in scope, and many of those dead | `out_of_scope.log` of 334 MB; 75 of the 119 endpoints dalfox tested are `http://` addresses from the archive, none checked for being alive first; 56 of 197 scripts answer 404 | the filter proposed for v1.6: ask each address once, keep the alive and the parameterised, keep the rest as files; rank with AI where `ai.allowed` is true |
| **One address, several spellings** — `http://` and `https://`, a `:80` on an `https://`, a trailing slash — each a row, a request and a candidate | 10 live hosts for 5 sites; the same 56 scripts asked for twice. The two origins per site are no longer stored since 13 Dec (section 4.5); the rest is | one origin per host; scheme, port and slash normalised before the store |
| **A script that answered 404 is asked for again on every run** | the same 56 addresses, in the crawl and again in the JS passes | remember the answer |
| **Two fuzzers over one wordlist:** ffuf and feroxbuster each ask for the whole list | about 24,000 + 24,000 requests under `standard` and 40,240 under `deep`, for +2 and +7 on one host and nothing on the other four | one fuzzer by default — feroxbuster: it extracts links, and it was answered where ffuf was refused — and the second as an option |
| **Nothing says how much a run will send before it sends it.** The lists a profile ships with are 63,088 (`standard`) and 119,600 (`deep`) words, per host and per fuzzer, under a 20-minute ceiling per tool | both replaced in `scope.yaml`, by 4,751 and 20,115 words, for a first run on a production target | an estimate per stage before the first request (words × hosts × fuzzers), and a confirmation above a limit |
| **katana runs to its ceiling:** 1,800 s and it was still going, with about 80 headless-browser processes to its name. Kept to its hosts since v1.5.1, and it changed nothing on a single-page app: on Juice Shop (14 Dec, section 5.6) it ran to the ceiling again, and with the old options it found about the same in the same time | `⚠ katana: timed out after 1800s (partial output kept)`: 505 URLs on 13 Dec, 1,538 of the addresses it reported on 26 other hosts of the domain (section 4.5); +220 on one host on 14 Dec. The cause is the number of addresses it starts from: 69 on Juice Shop, each a page load in a headless browser | fewer starting addresses — the pages, a cap per host — and a limit on what it follows rather than on the clock; its browser processes counted and reaped |
| **nmap is run once per address**, and behind a CDN the address is not the host's: two of the five names shared one address at that moment, and the address two tools resolved the same name to was not the same | 4 runs for 5 hosts; the services are recorded under the CDN's addresses, so they cannot be tied to a host. Three of the four were a CDN's edge (section 4.6) | the open ports of one address are asked once. (A name on a CDN is not port-scanned since 14 Dec, section 4.6) |
| **A template exclusion is an environment variable and a copy of the templates** (section 5.4). Forgetting the variable on this target means default-login attempts | — | `nuclei: exclude:` in `scope.yaml`, passed to nuclei as `-exclude-templates`, and shown by `arsenal status` |

**Noise in what is stored**

| Problem | Seen on 13 Dec | Proposed |
| --- | --- | --- |
| **A dry run of an engagement where nothing has run yet prints `FAILED` for every stage after the first**, and `arsenal run` exits 1: there is nothing to show because nothing has run | the lab run of 13 Dec (section 5.5) | a dry run says that; a configuration error stays an error |
| **The two fuzzers disagree on one host:** 2 paths and 7 on the same site, from the same list | `aichat`: ffuf +2, feroxbuster +7 — it extracts links from the pages it finds (10 on this host) | known; the reason to keep the one that extracts links |
| **feroxbuster's one hit under `deep` was the site root.** `https://host/` is not the live host `https://host`, and the target of its redirect was not stored | `+1 paths found` | origins without a trailing slash. (The target of a redirect is stored since 13 Dec, section 4.5) |
| **A query string without `=` is a parameter:** `?Paul%20Elias` became a parameter named "Paul Elias" and was handed to arjun | `arjun → https://marine.honda.com/?Paul%20Elias` | a parameter needs a name and an `=` |
| **A path an app builds by concatenation comes out empty-named** — `assets/.css`, `config/.json`, `assets/assets/…`, `/:sessionId` — and is stored as a URL and listed as an endpoint | `honda-deep`: 4 of its 21 URLs | a path whose last segment is empty, or a route parameter, is not an endpoint |
| **SAN names in a certificate are stored as a TLS record and not fed back as names** | `green.automobiles.honda.com`, `inlanding.honda.com`, in the five records | a SAN name under the scope's domains is a name to enumerate |

---

## 8. Roadmap

Since 10 Dec 2026 the roadmap has its own file, so the plan is not kept in two
places: [ROADMAP.md](ROADMAP.md). It holds where the project is (stage by stage),
what does not change, and what comes next — v1.6 external intelligence and the rest
of what v1.5 started, v1.7 the bug-bounty operating model, v2.0 the AI layer.
