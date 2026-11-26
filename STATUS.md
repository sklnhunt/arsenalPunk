# Pentest Arsenal — Status & Plan

_As of 26 Nov 2026 · Krunal Savaliya_

**This file (`~/pentestArsenal/STATUS.md`, inside the git repo) is the source of truth.**
The Desktop copy is retired. All arsenal code changes happen in WSL from now on;
the Desktop folder only holds the Excel tracker, referenced from WSL via `/mnt/c`.

A web-app pentest + bug-bounty toolkit: a methodology checklist, a 221-case test
tracker, a WSL toolchain, and **arsenal** (v1.2.0) — a scope-aware Python orchestrator
that runs the recon/enumeration pipeline with hard scope enforcement, per-tool
provenance, and candidate lists for manual testing. It never auto-exploits.

---

## 1. What we built

### 1.1 Methodology checklist (Claude doc)
**[Web App Pentest Checklist 2026](https://claude.ai/artifact/HzJS5VF7RAA5N8mX26PJQy)** — tick-box
checklist per phase: pre-engagement, lab setup (WSL2 + Burp Pro, Firefox pentest profile,
FoxyProxy, AI layer), recon, scanning, exploitation quick-reference, post-exploitation, reporting.

### 1.2 Test-case tracker (Excel)
`WebApp_Pentest_Tracker_2026.xlsx` — **221 test cases** mapped to OWASP WSTG + OWASP Top 10:2025 /
API Top 10 / LLM Top 10 / Agentic Top 10. Dashboard with coverage %, per-category sheets,
Findings log with CVSS 4.0, Tool Arsenal inventory.
Lives on Windows (edited in Excel); WSL references it via
`/mnt/c/Users/ksava/OneDrive/Desktop/Pentest Arsenal/WebApp_Pentest_Tracker_2026.xlsx`.

### 1.3 WSL toolchain (Ubuntu 22.04, WSL2)
- **ProjectDiscovery suite** via `pdtm`: subfinder, dnsx, naabu, httpx, katana, nuclei, tlsx,
  alterx, asnmap, urlfinder, interactsh
- **Recon/scan:** amass, puredns + massdns, gau, waymore, jsluice, xnLinkFinder, trufflehog,
  ffuf, feroxbuster, arjun, wafw00f, graphw00f, dalfox, nmap
- **Exploitation (manual):** sqlmap, ghauri, commix, jwt_tool, phpggc, ysoserial, detect-secrets
- **Wordlists:** SecLists, PayloadsAllTheThings, OneListForAll, Assetnote API routes, DNS lists

### 1.4 arsenal — recon orchestrator (v1.2.0)

| Stage | Tools (overlapping ones merged + deduped) |
| --- | --- |
| passive | asnmap · subfinder + amass · gau + waymore + urlfinder · trufflehog (if `github_org` set) |
| active | alterx → puredns · dnsx · naabu → nmap · httpx |
| crawl | katana (headless) · jsluice + xnLinkFinder on JS |
| discover | ffuf + feroxbuster · arjun · wafw00f · tlsx · graphw00f / wpscan (tech-routed) |
| scan | nuclei · dalfox (on XSS candidates) |

Key features:
- **Scope guard** — every host/IP/URL checked against `scope.yaml` before use. Exclusions win.
  Since v1.2, **bare IPs are out of scope unless covered by `in_scope.cidrs` or resolved from an
  in-scope domain during the run** (harvested IP-literal URLs are dropped, logged, never touched).
- **Profiles** — `quick`, `standard`, `deep`, `stealth`; `rate_limit` in scope.yaml is a hard ceiling
- **Resume** — completed stages skipped unless `--force`; `--dry-run` prints commands only
- **Visible failures** — per-tool ✓/⚠ with real error lines; end-of-run problem summary
- **Candidate lists** — unique endpoint+parameter patterns per bug class; `params.txt`; full lists in `<bucket>_all.txt`
- **Integrations** — `burp` (feed URLs through Burp), `sync` (tracker), `triage` (Claude Code, needs `ai.allowed: true`)
- **Secrets hygiene (v1.2)** — trufflehog results are stored as detector + source location only;
  raw secret bytes never enter the store, reports, or AI prompts

```bash
arsenal doctor | init <name> --domain <host> [--cidr ...] [--tracker <xlsx>]
arsenal run <name> --profile quick|standard|deep|stealth [--stage <s>] [--force] [--dry-run]
arsenal status | candidates | report | burp | sync | triage | update | version
```

### 1.5 Git repo (v1.2)
`~/pentestArsenal` is now a git repo (branch `main`): arsenal code, config/, tests/, README,
STATUS.md. Wordlists, cloned tool repos, ARTEX, jars, and backups are gitignored. Tags:
`v1.1.0` (baseline as shipped) → `v1.2.0` (scope hardening). Run `python3 tests/test_scope.py`
after touching scope.py or candidates.py.

---

## 2. Where the files are

| Path | What |
| --- | --- |
| `~/pentestArsenal/` (WSL) | **Git repo — canonical arsenal code, config, tests, this doc** |
| `~/engagements/<name>/` (WSL) | Per-engagement output: scope.yaml, assets.db, recon/, candidates/, report, logs |
| `~/engagements/vulnasp/` | testasp.vulnweb.com engagement (scope.yaml only — no scan has run yet) |
| `C:\Users\ksava\OneDrive\Desktop\Pentest Arsenal\WebApp_Pentest_Tracker_2026.xlsx` | Tracker (edit in Excel) |
| `C:\...\Pentest Arsenal\arsenal-orchestrator\`, `arsenal-v1.1.tar.gz` | **Stale — safe to delete** |
| `C:\...\Pentest Arsenal\PentestArsenal_Status.md` | **Stale — superseded by this file** |

Environment notes: `~/.bashrc` prepends `~/.pdtm/go/bin` to PATH (fixes the Python `httpx` clash);
`~/.local/bin/graphw00f` wraps the cloned repo; asnmap is authenticated with a PDCP API key.

---

## 3. Issues hit and fixed

| Problem | Cause | Fix |
| --- | --- | --- |
| pipx installs all failed | pipx shared venv had no pip | `rm -rf ~/.local/pipx/shared`, reinstall |
| httpx found 0 live hosts | Python httpx shadowed PD build | `~/.pdtm/go/bin` first on PATH |
| testssl.sh missing | symlink loop | replaced by tlsx |
| OneDrive reverted config files | overwrite-rollback behavior | everything lives in WSL git now |
| Tool failures looked like "+0 assets" | runner hid errors | v1.1 progress + ⚠ warnings |
| 600+ noisy candidates per bucket | archived payload variants | v1.1 pattern collapsing |
| **Bare IPs passed scope** (v1.1 bug) | "no CIDRs defined" fallback allowed any IP-literal URL → `arsenal burp` would fetch out-of-scope hosts | **v1.2: IPs are opt-in; only registered/CIDR IPs pass** |
| **Secret values in store/report** | trufflehog parser stored `Raw[:12]` | **v1.2: store detector + source ref only** |
| Version metadata mismatch | pyproject 1.0.0 vs `__version__` 1.1.0 | **v1.2: both 1.2.0, editable reinstall verified** |
| Engagements vanished (vulnasp/vulnweb not on disk) | presumably deleted; doc claimed they existed | vulnasp re-created; doc now tracks on-disk truth |

---

## 4. Current progress

- [x] Checklist doc, Excel tracker, WSL toolchain, arsenal v1.2.0 installed
- [x] Git repo with tests (`tests/test_scope.py`, 7 checks) + tags v1.1.0 / v1.2.0
- [x] Scope hardening + secrets redaction + version sync (v1.2.0)
- [x] Pipeline validated via `--dry-run` (template rendering, no traffic)
- [x] `vulnasp` engagement re-created (testasp.vulnweb.com, tracker linked)
- [ ] **End-to-end `quick` run on vulnasp** (passive → active → crawl → discover → scan)
- [ ] Review `recon_report.md` + `candidates/` (expect `showforum.asp?id=`, `showthread.asp?id=` in sqli/params)
- [ ] Live-test `arsenal burp` (Burp running) and `arsenal sync`
- [ ] v1.3 quick-win tools (see roadmap)

---

## 5. Roadmap — coverage gaps for bug bounty + AI direction

### v1.3 — quick wins (pure config + parser work)
- **dnsreaper** in discover/scan — subdomain takeover detection (top bug-bounty find class)
- **jsluice secrets mode** (`jsluice secrets -i`) alongside `jsluice urls` — hardcoded keys in JS
- **theHarvester** in passive — emails/hosts → password-reset account enum, credential lists
- naabu `-p -` (full ports) in `deep`; nuclei tag sets per profile (exposures, takeover, misconfig)

### v1.4 — external intelligence stage (new `surface` stage)
- **Shodan / Censys / Netlas** by domain + CIDR: services, banners, certs — finds assets DNS misses.
  API keys in `~/.config/arsenal/keys.yaml` (outside the repo, gitignored).
- **GitHub code-search dorking** — `"target.com"` + dorks (password, api_key, .env, internal URLs)
  across ALL of GitHub, not just the org (trufflehog only covers the org). Needs a GitHub PAT.
- **subfinder API keys** (SecurityTrails, VirusTotal, censys) — free tier, better subdomain yield
- Search-engine dork generation (GHDB-derived, per target) → emitted as a manual review list;
  execution via search APIs only — no scraping

### v1.5 — bug-bounty operating model
- **`arsenal watch`** — scheduled re-run of passive + light active; **diff** against the store
  (`first_seen` timestamps already exist); **notify** (Discord/Telegram webhook) on new
  subdomains/ports/params/endpoints. First-mover advantage = the bug-bounty game.
- VHost/host-header fuzzing (ffuf `Host: FUZZ.domain` against origin IP) for CDN-fronted targets

### v2.0 — AI layer (offensive, human-in-the-loop)
- AI as **analyst**: rank candidates, review JS for auth flows/hidden params, rank dork results,
  map candidates → the 221 tracker test cases, summarize nuclei noise vs signal
- AI as **planner**: per-candidate attack plans (ready-to-run sqlmap/ghauri/dalfox command lines,
  rate-limited, in-scope) — **AI writes the plan, the human pulls the trigger**
- `ai.allowed` stays the gate for client work; bug-bounty programs each have their own AI/data
  policy — check per program. ARTEX (AGPL) stays a lab experiment; arsenal remains the
  deterministic, auditable pipeline for anything client-facing.
