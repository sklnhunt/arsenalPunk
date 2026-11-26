# arsenal — recon & enumeration orchestrator

A scope-aware Python tool that drives the recon/enumeration stage of a web-app
pentest using the tools you already installed in WSL. It runs overlapping tools
side by side, merges and de-duplicates their results (tagging each asset with the
tool that found it), enforces the engagement scope before any tool touches a
target, logs every command, and produces candidate lists for manual testing.

**It does recon through light scanning. It does not auto-exploit.** sqlmap,
ghauri, SSTImap, etc. stay in your hands.

## Install (run inside WSL)

Merge this package into your existing `~/pentestArsenal` so `arsenal/`, `config/`
and your `wordlists/` sit side by side. Then **editable install** (keeps the
wordlist/config paths pointing at this folder):

```bash
cd ~/pentestArsenal
pip install -e .               # deps: typer, rich, pyyaml, openpyxl
```

`arsenal` then works from any directory; engagements are stored in
`~/engagements/<name>/` (override with `ARSENAL_HOME`).

> If you prefer an isolated `pipx install .`, set the base dir so it can find
> `config/` and `wordlists/`:
> `export ARSENAL_BASE=~/pentestArsenal` (add it to `~/.bashrc`).
> `arsenal doctor` prints the base dir it resolved, so you can confirm.

## First run

```bash
arsenal doctor                           # check tools, wordlists, resolvers
arsenal init acme --domain acme.com --cidr 203.0.113.0/24 --tracker ~/WebApp_Pentest_Tracker_2026.xlsx
# >>> edit ~/engagements/acme/scope.yaml  (out-of-scope, github_org, ai.allowed) <<<
arsenal run acme --profile standard      # full pipeline
arsenal status acme                      # progress + asset counts
arsenal sync acme                        # push recon status into your Excel tracker
```

Everything lands in `~/engagements/acme/`: `recon/` (raw tool output),
`assets.db` (merged results), `candidates/` (per-bug-class URL lists),
`recon_report.md` / `.html`, `activity.log`, and `out_of_scope.log`.

## Stages

`passive → active → crawl → discover → scan`

Run one at a time with `--stage`, re-run with `--force`. A completed stage is
skipped on the next run so you can resume.

| Stage | Tools (overlapping ones merged) |
|---|---|
| passive | asnmap · subfinder+amass · gau+waymore+urlfinder · trufflehog |
| active | alterx→puredns · dnsx · naabu→nmap · httpx |
| crawl | katana · jsluice+xnLinkFinder |
| discover | ffuf+feroxbuster · arjun · wafw00f · testssl · graphw00f · wpscan (tech-routed) |
| scan | nuclei · dalfox (on XSS candidates) |

## Profiles

`quick · standard · deep · stealth` — set rate, threads, wordlist and crawl
depth. **stealth** runs passive + light active only and skips every scanner and
fuzzer. The engagement `rate_limit` in `scope.yaml` is a hard ceiling no profile
can exceed. Edit `config/profiles.yaml` to tune.

## Scope (safety)

`scope.yaml` is checked before any host/IP/URL is touched. Out-of-scope items are
written to `out_of_scope.log` and never scanned. CDN/cloud IPs are scoped by
hostname, not range. Edit in/out domains and CIDRs there.

## Optional integrations

- `arsenal burp acme` — feed live hosts + candidate URLs through Burp (default
  `127.0.0.1:8080`) so the site map fills before manual work.
- `arsenal sync acme` — set Recon rows to *In Progress* and add evidence paths in
  the tracker. **Never touches Status=Pass/Fail or Severity — those stay yours.**
- `arsenal triage acme` — Claude Code ranks targets and suggests tests. **Only
  runs when `ai.allowed: true` in scope.yaml.** Sends summarised recon (not raw
  secret values) to the model, so enable only with client approval.

## Customising tools

`config/tools.yaml` holds every command as a template with placeholders
(`{target}`, `{outfile}`, `{rate}`, `{wordlist}`, …). Change flags there without
touching code. Add a tool by adding an entry plus, if its output format is new, a
parser in `arsenal/parsers.py`.

## Layout

```
pentestArsenal/
├── arsenal/        # package: cli, scope, store, runner, pipeline, candidates, report, integrations
├── config/         # tools.yaml, profiles.yaml  (edit these)
├── templates/      # your custom nuclei templates
└── wordlists/      # your existing wordlists (used as-is)
```
