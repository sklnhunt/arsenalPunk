# Pentest Arsenal — Status & Plan

_As of 5 Dec 2026 · Krunal Savaliya_

**This file (`~/pentestArsenal/STATUS.md`, inside the git repo) is the source of truth.**
All arsenal work happens in WSL. The Desktop folder only holds the Excel tracker, which
arsenal reads through `/mnt/c`.

A web-app pentest + bug-bounty toolkit: a methodology checklist, a 221-case test
tracker, a WSL toolchain, and **arsenal** (v1.3.0), a scope-aware Python orchestrator
that runs the recon/enumeration pipeline with hard scope enforcement, per-tool
provenance, and candidate lists for manual testing. It never auto-exploits.

**v1.3.0 is the first release that has run end to end on a real target.** Before it,
only the passive stage had ever executed, and several tools and parsers had never
seen real output. See section 4.2 for what that turned up.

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
- **Recon/scan:** amass (v5), puredns + massdns, gau, waymore, jsluice, xnLinkFinder, trufflehog,
  ffuf, feroxbuster, arjun, wafw00f, graphw00f, dalfox, nmap
- **Exploitation (manual):** sqlmap, ghauri, commix, jwt_tool, phpggc, ysoserial, detect-secrets
- **Wordlists:** SecLists, PayloadsAllTheThings, OneListForAll, Assetnote API routes, DNS lists

### 1.4 arsenal — recon orchestrator (v1.3.0)

| Stage | Tools |
| --- | --- |
| passive | asnmap · subfinder + amass · gau + waymore + urlfinder · trufflehog (if `github_org` set) |
| active | alterx → puredns · dnsx · naabu → nmap · httpx |
| crawl | katana (headless, seeded from known endpoints) · jsluice + xnLinkFinder on JS |
| discover | ffuf + feroxbuster · arjun · wafw00f · tlsx · graphw00f / wpscan (tech-routed) |
| scan | nuclei · dalfox (on every parameterised endpoint) |

Behaviour that matters when you rely on it:

- **Scope guard.** Every host, IP and URL is checked against `scope.yaml` before use; exclusions
  win. A bare IP is out of scope unless covered by `in_scope.cidrs` or resolved by arsenal itself
  from an in-scope domain during the run. Dropped items go to `out_of_scope.log`.
- **The target itself is always enumerated.** The scope's root domains are added to the active
  stage regardless of what passive sources found.
- **A stage that ends with nothing usable is marked `failed`**, not `done`, so it is not skipped
  on resume, and `arsenal run` exits with code 1. (`active` with no live host; `crawl`,
  `discover`, `scan` with no live host. A stealth-profile skip is not a failure.)
- **A timed-out tool is killed with its whole process group.** No scanner outlives its stage.
- **A tool that finds nothing is not the same as a tool that failed.** Exit 0 with an empty file
  is reported for tools marked `expect_output`; exit codes that mean "found something"
  (`ok_exit_codes`, for nuclei and dalfox) are accepted only when output was written.
- **Candidate lists are filtered.** Archive junk (control characters, malformed parameter names,
  query strings on static files, every spelling of `../`) is left out; a pattern whose only
  archived variants carry payloads gets a rebuilt sample with empty values; a parameter whose
  *value* is shaped like a file path is listed as an inclusion lead whatever its name.
- **Content discovery stores endpoints only:** success, redirect, 401 or 403, and not a traversal
  payload. 404/400 pages and 500s from a broken front page are dropped. Raw tool output keeps
  everything in `recon/`.
- **Secrets never enter the store.** trufflehog results are stored as detector + location.
- **amass v5 is handled as what it is:** `enum` (the engine collects) then `subs` (prints the
  names). arsenal starts the engine only when none is running and stops the one it started; an
  engine that was already running is left alone. amass binds port 4000 on every interface.

```bash
arsenal doctor | init <name> --domain <host> [--cidr ...] [--tracker <xlsx>]
arsenal run <name> --profile quick|standard|deep|stealth [--stage <s>] [--force] [--dry-run]
arsenal status | candidates | report | burp | sync | triage | update | version
```

`config/tools.yaml` keys per tool: `sends_traffic`, `expect_output`, `ok_exit_codes`,
`disabled`. `config/profiles.yaml`: `rate`, `threads`, `wordlist`, `katana_depth`, `fuzz_depth`.

### 1.5 Git repo and tests
`~/pentestArsenal` is a git repo (branch `main`): code, config/, tests/, README, this file.
Wordlists, cloned tool repos, ARTEX, jars and backups are gitignored.
Tags: `v1.1.0` (as shipped) → `v1.2.0` (scope hardening) → `v1.3.0` (real-data fixes).

```bash
cd ~/pentestArsenal && python3 -m unittest discover -s tests -p 'test_*.py'     # 74 tests
```

Parser tests use output shapes taken from the tool versions installed on this machine. Three
run the real `tools.yaml` commands (jsluice, dalfox) or a stub (`amass`) against a throwaway
local server or script, so they need no network.

---

## 2. Where the files are

| Path | What |
| --- | --- |
| `~/pentestArsenal/` (WSL) | Git repo: arsenal code, config, tests, README, this doc |
| `~/engagements/<name>/` (WSL) | Per-engagement output: scope.yaml, assets.db, recon/, candidates/, report, logs |
| `~/engagements/vulnasp/` | The test engagement: all five stages run with `quick` |
| `~/engagements/vulnasp/console_*.log` | Console output of each stage as it ran on 5 Dec |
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

### Open: every name lookup in WSL stalls about 5 seconds
Measured 5 Dec: a lone A lookup takes ~40 ms, the combined A+AAAA lookup that the system
resolver does by default (so what curl and Python get) takes 5.1 s, four times out of four. One of
the two parallel replies is being dropped between WSL and 8.8.8.8 and the resolver waits out its
timeout. With `single-request` the same lookup took 59 ms.

The Go tools looked unaffected in one httpx check (run once). `arsenal burp` will be hit hard: it
opens a new connection for every URL.

**Not fixed yet.** `/etc/resolv.conf` carries the immutable flag (`lsattr` shows `i`), which is
why `sudo tee` failed with "Operation not permitted". Needs sudo, so it is a manual step:

```bash
sudo chattr -i /etc/resolv.conf
echo 'options single-request' | sudo tee -a /etc/resolv.conf
sudo chattr +i /etc/resolv.conf        # put the lock back: generateResolvConf is off in /etc/wsl.conf
getent ahosts example.com >/dev/null    # should return in well under a second
```

- httpx v1.12.0 reports itself outdated. `arsenal update` was **not** run: it would change tool
  versions underneath parsers that have just been validated against the current ones.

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

---

## 5. The first real end-to-end run

Target `testasp.vulnweb.com` (Acunetix's public test site), profile `quick`, rate ceiling 100
req/s, engagement `vulnasp`. Its front page answers HTTP 500 (it was 200 on 26 Nov) and port 443
does not answer, which shaped several results below.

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

---

## 6. Current progress

- [x] Checklist doc, Excel tracker, WSL toolchain
- [x] Git repo, tags v1.1.0 / v1.2.0 / v1.3.0, 74 tests
- [x] **All five stages run on a real target** (quick profile) and validated against real output
- [x] `recon_report.md` lists the endpoints themselves; `candidates/` reviewed
- [x] amass re-enabled for v5 and verified against the real tool
- [ ] **DNS stall fix** (needs sudo; commands in section 3)
- [ ] Live-test `arsenal burp` (with Burp running), `arsenal sync`, `arsenal triage`
- [ ] A second engagement to confirm the whole thing on an untouched target
- [ ] v1.4 items below

---

## 7. Known limitations, and what is not verified yet

Read this before trusting a "0 findings" or an empty list.

- **Only the `quick` profile has ever run.** `standard`, `deep` and `stealth` are untested.
- **nuclei runs in automatic mode**, which is technology-driven: 61 templates on this target.
  It is not a broad vulnerability scan. Wider template sets per profile are on the roadmap.
- **arjun is only run against the front page.** On a host whose front page errors, no parameter
  discovery happens at all, as here.
- **Not exercised on real data:** trufflehog (checked on throwaway local files and a throwaway
  repo only; no `github_org` was set), the tlsx parser (target has no TLS), the xnLinkFinder
  parser (its empty result was legitimate), graphw00f, wpscan (not installed).
- **Not tested at all:** `arsenal burp`, `arsenal sync`, `arsenal triage`.
- **feroxbuster at depth 1 has not been re-run**; the corrected parser was checked by re-reading
  its real output file. Expect about the 6.5 minutes ffuf took.
- **The store keeps junk URLs** (most of the 1,464 are archive noise). The candidate lists filter
  them; `arsenal burp` would still be fed everything, capped at 2,000 URLs.
- **Crawl seeds:** of 58 seeds on this target, 40 are scanner artifacts that are syntactically
  indistinguishable from real paths. Each costs one 404.
- **Several tool versions were validated, and tools update.** `arsenal update` after a validated
  run can silently invalidate a template or parser again. This is the root cause of most of
  section 4.2; making `arsenal doctor` check versions is a v1.4 item.
- The target's own oddities (front page 500, no TLS) limited what crawl, arjun and tlsx could show.

---

## 8. Roadmap

### v1.4 — close the gaps this run exposed
- **`arsenal doctor` checks tool versions** against the ones each template and parser was
  validated with (a `validated_with` version per tool in `tools.yaml`).
- **arjun on real endpoints** (the candidate samples), not only the front page.
- **nuclei template sets per profile**: automatic for `quick`; exposures / misconfig /
  default-login / takeover tags for `standard`; full set for `deep`. Decide how `info`
  findings are shown.
- **Re-run a single tool** without re-running its stage (`arsenal run <name> --tool <t>`).
- **Feed `arsenal burp` clean URLs** (candidates + filtered store), not everything.
- **Parallel passive stage**; time caps for amass and waymore in `quick`.
- dnsreaper (subdomain takeover), `jsluice secrets` mode, theHarvester.

### v1.5 — external intelligence (new `surface` stage)
- Shodan / Censys / Netlas by domain and CIDR; keys in `~/.config/arsenal/keys.yaml`, outside the repo.
- GitHub code-search dorking across all of GitHub, not only the org (needs a PAT).
- subfinder API keys; search-engine dork *lists* for manual review (no scraping).

### v1.6 — bug-bounty operating model
- `arsenal watch`: scheduled re-runs, diff against the store (`first_seen` is already recorded),
  notifications on new names, ports, parameters and endpoints.
- VHost / Host-header fuzzing for CDN-fronted targets.

### v2.0 — AI layer (human-in-the-loop)
- AI as analyst: rank candidates, review JS for auth flows and hidden parameters, map
  candidates to the tracker's test cases, separate nuclei signal from noise.
- AI as planner: per-candidate, ready-to-run and in-scope command lines; **the human pulls the trigger.**
- `ai.allowed` remains the gate for client work; check each program's own AI policy.
  ARTEX (AGPL) stays a lab experiment.
