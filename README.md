# arsenal

**Scope-aware recon and enumeration for web application pentests.**

`arsenal` runs the recon pipeline with the tools you install, checks every target
against `scope.yaml`, merges results into one SQLite store, and hands over candidate
lists and a report for manual testing. It does not auto-exploit.

[Guide](docs/guide.md) · [Overview](docs/arsenal-overview.html) · [Status](STATUS.md) · [Roadmap](ROADMAP.md)

## At a glance

- **6 stages:** `passive → surface → active → crawl → discover → scan`
- **33 steps:** 28 tools + 5 built-in steps
- **369 tests**
- **v1.5.1** plus unreleased changes

## Pipeline

| Stage | Purpose | Tools |
|---|---|---|
| `passive` | names, ASNs, takeovers, archived URLs, GitHub secrets | asnmap · subfinder · amass · theHarvester · dnsreaper · gau · waymore · urlfinder · trufflehog |
| `surface` | third-party intelligence, no target traffic | Shodan · Censys · Google dorks · GitHub code search |
| `active` | resolution, ports, services, live hosts | alterx · puredns · dnsx · naabu · nmap · httpx |
| `crawl` | endpoints, methods and secrets from scripts | katana · jsluice passes |
| `discover` | content, parameters, listings, WAF, TLS | ffuf · feroxbuster · arjun · listing · wafw00f · tlsx |
| `scan` | known issues and XSS | nuclei · dalfox |

- **Scope first.** Every host, IP and URL is checked when it enters the store and again
  whenever a later stage builds a list from what is stored.
- **One store.** Results are merged and deduplicated; provenance records every tool.
- **A "nothing" says why.** Nothing found, failed requests, a target that stopped
  answering and a fuzzer that a CDN refuses are reported separately.
- **Resumable.** Finished stages are skipped; task starts/finishes are recorded in
  `tasks` and `events`.
- **Parallel discovery.** `discover` runs one task per live host; workers split the
  engagement's rate ceiling.
- **Logged.** Every command is in `activity.log`.

Details are in the [guide](docs/guide.md#stages).

## Install

Linux or WSL, Python 3.12 and Go 1.27. Some tools need Rust or pipx.

```bash
cd pentestArsenal
pip install -e .
arsenal doctor
```

Engagements go to `~/engagements/<name>/`; set `ARSENAL_HOME` to put them elsewhere.
With an isolated `pipx install .`, also set `ARSENAL_BASE` to this checkout.

### Tools and wordlists

The command-line tools and wordlists are yours to install. The validated versions,
the install commands, wordlists and the dnsReaper checkout are in the
[guide](docs/guide.md#install). `arsenal doctor` lists what is missing; a missing tool
is skipped, a missing wordlist fails the fuzzer that needs it.

## Quick start

```bash
arsenal init acme --domain acme.com --cidr 203.0.113.0/24
nano ~/engagements/acme/scope.yaml
arsenal run acme --profile standard
arsenal status acme
```

`scope.yaml` controls everything. Its main fields:

```yaml
domain: acme.com
in_scope:
  domains: [acme.com, "*.acme.com"]
  cidrs: ["203.0.113.0/24"]
out_of_scope:
  domains: []
  cidrs: []
# ports: [80, 443, 3000]
rate_limit: 100
ai:
  allowed: false
tracker: ""
```

A target that is an address and port:

```bash
arsenal init lab --domain 172.24.77.67 --ports 3000
arsenal run lab --profile quick
```

An engagement writes `assets.db`, `recon/`, `candidates/`, `recon_report.md`,
`recon_report.html`, `activity.log` and `out_of_scope.log` under its folder.

## Commands

| Command | Purpose |
|---|---|
| `arsenal doctor [--profile P]` | Check tools, versions, wordlists, resolvers and nuclei templates |
| `arsenal init NAME --domain D [--cidr C] [--ports N] [--tracker XLSX]` | Create an engagement |
| `arsenal run NAME [options]` | Run the pipeline |
| `arsenal status NAME` | Stage progress and asset counts |
| `arsenal candidates NAME` / `arsenal report NAME` | Regenerate candidate lists or the report |
| `arsenal burp NAME` / `arsenal sync NAME` / `arsenal triage NAME` | Burp feed, Excel tracker sync, Claude triage |
| `arsenal capabilities [--stage S]` | List capability ids, risk tiers and approval rules |
| `arsenal request NAME -c CAP -t URL [--param P]` | Record a pending intrusive/exploit request |
| `arsenal approvals NAME [--all]` / `arsenal approve NAME TASK` / `arsenal reject NAME TASK` | List, run or reject approval requests |
| `arsenal update` / `arsenal version` | Update tools and templates / print the version |

`arsenal run` options: `--profile, -p`, `--stage, -s`, `--tool` (repeatable),
`--workers, -w`, `--force`, `--dry-run`. See the
[guide](docs/guide.md#how-a-run-progresses) for how each behaves.

### Approval-gated validation

Capabilities outside the automatic pipeline are risk-tiered and approval-gated.
`validate.sqli` uses SQLMap for detection only (no data dump). A request records
the action; nothing runs until a person approves it, then one capability runs and
the command, stdout and stderr land under `evidence/<task-id>/`:

```bash
arsenal capabilities
arsenal request acme --capability validate.sqli \
  --target 'https://app.acme/search?q=1' --param q
arsenal approvals acme
arsenal approve acme req-...
```

The target is checked against scope when requested and again when approved.
`arsenal approve` is the human trigger; the agent layer will create requests here.

## Profiles

Profiles live in `config/profiles.yaml`.

| Profile | Rate | Threads | Workers | Wordlist | Crawl / fuzz depth | Nuclei templates |
|---|---:|---:|---:|---|---|---|
| `quick` | 150 | 40 | 4 | onelistforallmicro | 2 / 1 | exposures, misconfiguration, technologies |
| `standard` | 100 | 25 | 4 | raft-medium-words | 4 / 2 | quick + vulnerabilities, miscellaneous, cnvd, panels, default-logins, takeovers |
| `deep` | 80 | 20 | 2 | raft-large-words | 5 / 4 | all of `http/`, except token-spray, credential-stuffing, osint |
| `stealth` | 15 | 5 | 1 | onelistforallmicro | 2 / 1 | same as quick; no traffic to the target |

`rate_limit` in `scope.yaml` is the hard ceiling. Workers get an equal share of it.

## External intelligence keys

Optional keys for the `surface` stage live in `~/.config/arsenal/keys.yaml`
(or `ARSENAL_KEYS`), never in the repo:

```yaml
shodan: "..."
censys:
  personal_access_token: "..."
  organization_id: "..."   # required for Censys search
  tier: starter          # free|starter|search|core
google:
  api_key: "..."
  cx: "..."
github: "github_pat_..."

limits:                  # API queries per run; 0 skips the provider
  shodan: 10
  censys: 10
  google: 20
  github: 10
```

- `arsenal doctor` shows which keys are present, never their values.
- Censys uses the Platform API with a PAT. Search requires an `organization_id`; without one the provider is skipped. Legacy API ID/secret still works.
- Shodan is limited to 1 request/sec, Censys 25/sec, GitHub code search one every 6 seconds.
- A missing key skips that provider; `recon/dorks.txt` is written either way.
- API responses are cached under `recon/surface/cache/`; cached answers do not use the query budget.

## Safety

- Scope is checked on entry and again whenever a list is built; exclusions win.
- A third-party result is a lead, not a scope grant.
- Redirects are followed only in scope; the crawler stays on the hosts it is given.
  The headless browser caveat is in the [guide](docs/guide.md#scope).
- Tools and discovery workers share the engagement's rate ceiling.
- A target that stops answering ends the stage; nothing more is sent.
- Secrets are stored by kind and location, never by value.
- AI stays human-in-the-loop and is gated by `ai.allowed`.

## Integrations

- `arsenal burp NAME`: feed the application's URLs through Burp. From WSL, bind Burp's
  listener to the Windows host's address (not loopback) and pass `--proxy`.
- `arsenal sync NAME`: mark Recon rows in the Excel tracker; keeps a `.bak.xlsx` copy.
- `arsenal triage NAME`: ask Claude Code to rank targets; needs `ai.allowed: true`.

## Tests and layout

```bash
cd ~/pentestArsenal
python3 -m unittest discover -s tests -p 'test_*.py'       # 369 tests
```

```
arsenal/       package: cli, pipeline, scheduler, surface, scope, store, parsers, report
config/        tools.yaml, profiles.yaml
docs/          guide.md, arsenal-overview.html
tests/         unit tests and throwaway-server checks
templates/     custom nuclei templates
wordlists/     you install these
```

Read [STATUS.md](STATUS.md) for what works and what is not verified; read
[ROADMAP.md](ROADMAP.md) for what comes next.

## Status

v1.5.1. The five target-facing stages have run end to end on two real targets. The
`quick`, `standard`, `deep` and `stealth` profiles have all run; the full verification
list is in [Not verified yet](ROADMAP.md#not-verified-yet).

Unreleased: the `surface` stage, the scheduler behind parallel `discover`, API
tier/query budgets and the approval-gated capability registry. On 19 Dec:

- surface used real Shodan and GitHub keys over four scoped subdomains (two Honda,
  two Tesla); Censys was skipped without an organization_id and the Google dorks
  were written but not executed;
- `discover` ran with `--workers 2` on those engagements (two Honda and four Tesla
  live hosts, with ports limited to 80/443 and a nine-word list);
- `validate.sqli` has not been run against a real target yet.
