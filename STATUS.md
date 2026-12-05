# Pentest Arsenal — Status & Plan

_As of 5 Dec 2026 · Krunal Savaliya_

**This file (`~/pentestArsenal/STATUS.md`, inside the git repo) is the source of truth.**
All arsenal work happens in WSL. The Desktop folder only holds the Excel tracker, which
arsenal reads through `/mnt/c`.

A web-app pentest + bug-bounty toolkit: a methodology checklist, a 221-case test
tracker, a WSL toolchain, and **arsenal** (v1.4.0), a scope-aware Python orchestrator
that runs the recon/enumeration pipeline with hard scope enforcement, per-tool
provenance, and candidate lists for manual testing. It never auto-exploits.

**v1.3.0 was the first release that had run end to end on a real target. v1.4.0 is the
first that has run on two different kinds:** a classic multi-page site
(testasp.vulnweb.com) and a single-page app on an IP address and port (OWASP Juice
Shop). Each showed what the other could not: sections 4.2, 4.3 and 5.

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
  wafw00f, graphw00f, dalfox, nmap, trufflehog
- **Exploitation (manual):** sqlmap, ghauri, commix, jwt_tool, phpggc, ysoserial, detect-secrets
- **Wordlists:** SecLists, PayloadsAllTheThings, OneListForAll, Assetnote API routes, DNS lists
- **Installed but not used by arsenal:** xnLinkFinder (disabled, section 4.3)

### 1.4 arsenal — recon orchestrator (v1.4.0)

| Stage | Tools |
| --- | --- |
| passive | asnmap · subfinder + amass · gau + waymore + urlfinder · trufflehog (if `github_org` set). *Skipped when the target is a private address.* |
| active | alterx → puredns · dnsx (names only) · naabu → nmap · httpx |
| crawl | katana (headless, seeded from known endpoints) · jsluice (URLs) + jsluice-strings (bare API paths) on JS |
| discover | ffuf + feroxbuster · arjun · wafw00f · tlsx · graphw00f / wpscan (tech-routed) |
| scan | nuclei · dalfox (on every parameterised endpoint) |

Behaviour that matters when you rely on it:

- **Scope guard.** Every host, IP and URL is checked against `scope.yaml` before use; exclusions
  win. A bare IP is out of scope unless covered by `in_scope.cidrs`, resolved by arsenal itself
  from an in-scope domain during the run, or **the address the engagement is scoped to**. Dropped
  items go to `out_of_scope.log`.
- **The scope may be an address.** `domain: 172.24.77.67` is the target itself: in scope from the
  start, with no names to enumerate.
- **`ports` names what naabu scans.** `ports: [3000]` in `scope.yaml` replaces naabu's top 1,000
  (port 3000 is not among them). The list is validated before it reaches a command line; a bad
  one fails the stage with the reason.
- **The target itself is always enumerated.** The scope's root domains are added to the active
  stage regardless of what passive sources found.
- **A stage that ends with nothing usable is marked `failed`**, not `done`, so it is not skipped
  on resume, and `arsenal run` exits with code 1.
- **A timed-out tool is killed with its whole process group.** No scanner outlives its stage.
- **A tool that finds nothing is not the same as a tool that failed.** Exit 0 with an empty file
  is reported for tools marked `expect_output`; exit codes that mean "found something"
  (`ok_exit_codes`, for nuclei and dalfox) are accepted only when output was written.
- **JS is read twice.** `jsluice urls` reports what looks like a URL (a host, an extension, a
  parameter). `jsluice-strings` reads every string and template string that is a root-relative
  path of two or more segments — how a single-page app names its API.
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
- **Secrets never enter the store.** trufflehog results are stored as detector + location.
- **amass v5 is handled as what it is:** `enum` (the engine collects) then `subs` (prints the
  names). arsenal starts the engine only when none is running and stops, and reaps, the one it
  started; an engine that was already running is left alone. amass binds port 4000 on every
  interface.
- **`arsenal sync` rewrites the tracker in place and keeps the file as it was** beside it as
  `<name>.bak.xlsx`. It changes only the Status and Notes columns of the Recon sheet.
- **`arsenal burp` sends every URL through the proxy**, whatever `no_proxy` says. A 4xx from the
  target counts as fed: Burp has it in the site map.

```bash
arsenal doctor | init <name> --domain <host> [--cidr ...] [--ports ...] [--tracker <xlsx>]
arsenal run <name> --profile quick|standard|deep|stealth [--stage <s>] [--force] [--dry-run]
arsenal status | candidates | report | burp [--proxy <url>] | sync | triage | update | version
```

`config/tools.yaml` keys per tool: `sends_traffic`, `expect_output`, `ok_exit_codes`,
`disabled`. `config/profiles.yaml`: `rate`, `threads`, `wordlist`, `katana_depth`, `fuzz_depth`.

### 1.5 Git repo and tests
`~/pentestArsenal` is a git repo (branch `main`): code, config/, tests/, README, this file.
Wordlists, cloned tool repos, ARTEX, jars and backups are gitignored.
Tags: `v1.1.0` (as shipped) → `v1.2.0` (scope hardening) → `v1.3.0` (real-data fixes) →
`v1.4.0` (addresses, ports, JS endpoints).

```bash
cd ~/pentestArsenal && python3 -m unittest discover -s tests -p 'test_*.py'     # 124 tests
```

Parser tests use output shapes taken from the tool versions installed on this machine. Four run
real `tools.yaml` commands — jsluice's two passes, dalfox, and xnLinkFinder's — against a
throwaway local server, so they need no network. `arsenal sync` is tested against a generated
workbook with the real tracker's layout, `arsenal burp` against a recording proxy, and the stages
against a real engagement whose runner only renders commands (so the checks are on the commands
that would run, not on stubs).

---

## 2. Where the files are

| Path | What |
| --- | --- |
| `~/pentestArsenal/` (WSL) | Git repo: arsenal code, config, tests, README, this doc |
| `~/engagements/<name>/` (WSL) | Per-engagement output: scope.yaml, assets.db, recon/, candidates/, report, logs |
| `~/engagements/vulnasp/` | First test engagement (testasp.vulnweb.com): all five stages run with `quick` |
| `~/engagements/juice/` | Second test engagement (Juice Shop on `172.24.77.67:3000`). The discover stage was interrupted by the target's restart and finished without repeating the fuzzers (section 5.2) |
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
  not on 127.0.0.1 but on the Windows host's address (the default gateway). Matters for
  `arsenal burp` when Burp runs on Windows; Burp's listener must also bind to all interfaces.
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

---

## 6. Current progress

- [x] Checklist doc, Excel tracker, WSL toolchain
- [x] Git repo, tags v1.1.0 → v1.4.0, 124 tests
- [x] **Every stage run on two real targets** (quick profile) and validated against real output;
  on Juice Shop the discover stage without a complete feroxbuster run
- [x] DNS stall fix
- [x] `arsenal sync` verified on a copy of the real tracker; `arsenal burp` verified against a
  recording proxy; `arsenal triage` verified to refuse without `ai.allowed`
- [ ] `arsenal burp` against a real Burp listener
- [ ] `arsenal triage` with `ai.allowed: true` (a decision per engagement)
- [ ] A complete feroxbuster run at depth 1 on a target
- [ ] v1.5 items below

---

## 7. Known limitations, and what is not verified yet

Read this before trusting a "0 findings" or an empty list.

- **Only the `quick` profile has ever run.** `standard`, `deep` and `stealth` are untested on a
  target (stealth's commands are checked by a test, not by a run).
- **nuclei runs in automatic mode, and on a deliberately vulnerable application it reports
  nothing.** Automatic mode is technology-driven: 61 templates on testasp, 10 s on Juice Shop with
  no finding at or above `low`. With `info` included it names the product (OWASP Juice Shop) and
  stops; it never looked at `/metrics`, `/ftp` or `/api-docs`, which ffuf found. It is not a
  vulnerability scan. Wider template sets per profile are on the roadmap.
- **The JS path rule is a shape rule.** It keeps nested front-end routes as well as API paths (8
  of 59 on Juice Shop), and it drops an endpoint whose path holds an expression in the middle
  (`/rest/basket/${id}/checkout`): a leading one (`${hostServer}/rest/2fa/setup`) is fine.
- **arjun** runs on at most 25 endpoints per host, GET parameters only.
- **xnLinkFinder is disabled.** Its entry in `tools.yaml` has the reasons and a working command.
- **Not exercised on real data:** trufflehog (no `github_org` was set), the tlsx parser (neither
  target has TLS), graphw00f, wpscan (not installed), feroxbuster at depth 1 (its Juice Shop run
  was cut short by the restart; the parser was verified on the testasp file).
- **`arsenal burp` has never talked to a real Burp** (none was listening). `arsenal triage` has
  only been seen refusing.
- **A lab application restarted under content discovery** at up to 100 req/s with 40 parallel
  connections (section 5.2). The cause was not visible from WSL. On a target that matters, start
  from a lower `rate_limit`.
- **The store keeps junk URLs.** The candidate lists filter them; `arsenal burp` is still fed
  everything, capped at 2,000 URLs.
- **Several tool versions were validated, and tools update.** `arsenal update` after a validated
  run can silently invalidate a template or parser again. This is the root cause of most of
  section 4.2; making `arsenal doctor` check versions is a v1.5 item.

---

## 8. Roadmap

### v1.5 — close the gaps the runs exposed
- **`arsenal doctor` checks tool versions** against the ones each template and parser was
  validated with (a `validated_with` version per tool in `tools.yaml`).
- **nuclei template sets per profile**: automatic for `quick`; exposures / misconfig /
  default-login / takeover tags for `standard`; full set for `deep`. Run it on the known
  endpoints as well as on the hosts. Decide how `info` findings are shown: the product name is
  recon, not a vulnerability, and today it is thrown away.
- **Re-run a single tool** without re-running its stage (`arsenal run <name> --tool <t>`). The
  Juice Shop discover stage had to be finished by hand after the restart.
- **Feed `arsenal burp` clean URLs** (candidates + filtered store), not everything.
- **API endpoints with their methods**: jsluice `urls` reports methods; the strings pass could
  pair a path with the `get`/`post` call that carries it.
- **Parallel passive stage**; time caps for amass and waymore in `quick`.
- dnsreaper (subdomain takeover), `jsluice secrets` mode, theHarvester.

### v1.6 — external intelligence (new `surface` stage)
- Shodan / Censys / Netlas by domain and CIDR; keys in `~/.config/arsenal/keys.yaml`, outside the repo.
- GitHub code-search dorking across all of GitHub, not only the org (needs a PAT).
- subfinder API keys; search-engine dork *lists* for manual review (no scraping).

### v1.7 — bug-bounty operating model
- `arsenal watch`: scheduled re-runs, diff against the store (`first_seen` is already recorded),
  notifications on new names, ports, parameters and endpoints.
- VHost / Host-header fuzzing for CDN-fronted targets.

### v2.0 — AI layer (human-in-the-loop)
- AI as analyst: rank candidates, review JS for auth flows and hidden parameters, map
  candidates to the tracker's test cases, separate nuclei signal from noise.
- AI as planner: per-candidate, ready-to-run and in-scope command lines; **the human pulls the trigger.**
- `ai.allowed` remains the gate for client work; check each program's own AI policy.
  ARTEX (AGPL) stays a lab experiment.
