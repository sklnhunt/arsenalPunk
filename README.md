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
skipped on the next run so you can resume. A stage that finishes with nothing
usable (for example `active` finding no live host) is marked **failed** instead,
so it is not skipped, and `arsenal run` exits with code 1.

| Stage | Tools (overlapping ones merged) |
|---|---|
| passive | asnmap · subfinder+amass · gau+waymore+urlfinder · trufflehog (if `github_org`) |
| active | alterx→puredns · dnsx · naabu→nmap · httpx |
| crawl | katana (seeded from known endpoints) · jsluice+xnLinkFinder |
| discover | ffuf+feroxbuster · arjun · wafw00f · tlsx · graphw00f · wpscan (tech-routed) |
| scan | nuclei · dalfox (on every parameterised endpoint) |

**amass v5** works differently from the other tools: `amass enum` has a *collection
engine* (a daemon on port 4000) collect into amass's own database, and `amass subs`
prints the names found. arsenal runs both in order and looks after the engine: it
starts one only when none is running, and stops the one it started. An engine that
was already running is left alone. amass binds port 4000 on **every interface**.

## Profiles

`quick · standard · deep · stealth` — set rate, threads, wordlist, crawl depth
(`katana_depth`) and how deep feroxbuster recurses (`fuzz_depth`; ffuf never
recurses). **stealth** runs passive + light active only and skips every scanner and
fuzzer. The engagement `rate_limit` in `scope.yaml` is a hard ceiling no profile
can exceed. Edit `config/profiles.yaml` to tune.

Two things to know about what a profile does *not* change:

- nuclei runs in automatic mode (`-as`), which is technology-driven: it detected 5
  technology tags on the first real target and so executed 61 of 7,621 loaded
  templates. Broader template sets per profile are on the roadmap.
- Content discovery stores a hit only when it is an endpoint: a success, redirect,
  401 or 403, and not a traversal payload. 404 and 400 pages and 500s from a broken
  front page are dropped. The raw tool output keeps everything.

## Scope (safety)

`scope.yaml` is checked before any host/IP/URL is touched. Out-of-scope items are
written to `out_of_scope.log` and never scanned. CDN/cloud IPs are scoped by
hostname, not range. Edit in/out domains and CIDRs there.

A bare IP address is **out of scope unless** it is covered by `in_scope.cidrs` or
arsenal resolved it itself from an in-scope domain during the run. An IP-literal
URL harvested from public archives is therefore dropped, never scanned.

If a tool hits its time limit, the runner kills the tool's whole process group, so
no scanner keeps sending traffic after the stage has moved on.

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

Optional keys per tool:

| Key | Meaning |
|---|---|
| `sends_traffic: true` | touches the target; `stealth` skips it |
| `expect_output: true` | always writes output, so exit 0 + empty file is reported as a warning |
| `ok_exit_codes: [0, 1]` | exit codes that count as success (scanners exit 1 on findings); accepted only when output was written |
| `disabled: "<reason>"` | skip the tool and print the reason on every run |

A template containing `>`, `<` or `|` runs through a shell; quote substituted
paths in those (`'{infile}'`). Every other template runs without one.

## Tests

```bash
cd ~/pentestArsenal
python3 -m unittest discover -s tests -p 'test_*.py'
```

Parser tests use the output shapes of the tool versions installed on this machine.
Two of them run the real `tools.yaml` commands for jsluice and dalfox against a
throwaway web server on 127.0.0.1, and are skipped when the tool is not installed.

## Layout

```
pentestArsenal/
├── arsenal/        # package: cli, scope, store, runner, pipeline, candidates, report, integrations
├── config/         # tools.yaml, profiles.yaml  (edit these)
├── tests/          # python3 -m unittest discover -s tests -p 'test_*.py'
├── templates/      # your custom nuclei templates
├── STATUS.md       # what works, what was fixed, what is planned
└── wordlists/      # your existing wordlists (used as-is)
```
