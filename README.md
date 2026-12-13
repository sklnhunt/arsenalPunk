# arsenal

**Scope-aware recon and enumeration orchestrator for web application pentests.**

arsenal runs the recon stage of a web-app pentest with the tools you install yourself. It checks every target against the engagement scope, runs overlapping tools side by side, merges their results into one store, and hands over candidate lists for manual testing.

It does recon through light scanning. **It does not auto-exploit**: sqlmap, ghauri, SSTImap and the like stay in your hands.

| Document | What it holds |
|---|---|
| [docs/guide.md](docs/guide.md) | The detail behind this page: how a run progresses, how each stage works, notes on individual tools, how to read the output |
| [docs/arsenal-overview.html](docs/arsenal-overview.html) | The project as one page of pictures: where arsenal sits in a pentest, the pipeline, where it stands. GitHub shows the source; open the file in a browser |
| [STATUS.md](STATUS.md) | What works, what was fixed, and what is not verified |
| [ROADMAP.md](ROADMAP.md) | Where the project is going |

**Contents:** [How it works](#how-it-works) · [Install](#install) · [Quick start](#quick-start) · [Usage](#usage) · [Profiles](#profiles) · [Scope and safety](#scope-and-safety) · [Integrations](#integrations) · [Configuration](#configuration) · [Tests](#tests) · [Project layout](#project-layout) · [Status](#status)

## How it works

Five stages run in order, then arsenal writes the candidate lists and the report.

```
passive → active → crawl → discover → scan
```

| Stage | What it collects | Tools |
|---|---|---|
| `passive` | Names, ASN ranges, subdomain takeovers, archived URLs, secrets in a GitHub org | asnmap · subfinder · theHarvester · amass · dnsreaper · gau · waymore · urlfinder · trufflehog |
| `active` | Resolved names, open ports, live web hosts | alterx · puredns · dnsx · naabu · nmap · httpx |
| `crawl` | Endpoints from a headless crawl and from the page's scripts | katana · four jsluice passes |
| `discover` | Content, parameters, directory listings, WAF, TLS, WordPress | ffuf · feroxbuster · arjun · a built-in listing check · wafw00f · tlsx · graphw00f · wpscan |
| `scan` | Known issues and XSS on parameterised endpoints | nuclei · dalfox |

- **Scope first.** Every host, IP and URL is checked against the engagement's `scope.yaml` when it enters the store and again whenever a later stage builds a list from what is stored. A nuclei template that would ask another host is not run, the crawler stays on the hosts it is given, and a redirect is followed only where the scope covers. The headless crawl is a browser, and what it loads is not held (see *Scope and safety*).
- **One store.** Results are merged and de-duplicated, and each asset is tagged with the tool that found it.
- **A "nothing" says why.** A tool that found nothing, a tool whose requests failed, and a target that stopped answering are reported as three different things.
- **Resumable.** A finished stage is skipped on the next run; a stopped one runs again.
- **Logged.** Every command as it ran is written to `activity.log`.

How each stage works is in the [guide](docs/guide.md#stages).

## Install

Needs Linux or WSL with Python 3.12 (the version tested) and Go 1.27 (tested); some tools also need Rust and pipx.

```bash
cd pentestArsenal
pip install -e .          # dependencies: typer, rich, pyyaml, openpyxl
arsenal doctor            # tools, their versions, wordlists, resolvers
```

`arsenal` then works from any directory. Engagements are stored in `~/engagements/<name>/`; set `ARSENAL_HOME` to put them elsewhere.

With an isolated `pipx install .` instead, also `export ARSENAL_BASE=~/pentestArsenal` (add it to your `~/.bashrc`) so that arsenal finds `config/` and `wordlists/`.

### What else it needs

The tools and the wordlists are yours to install. **The versions below are the ones arsenal's command templates and parsers were validated with.** Newer ones exist for httpx (1.13.1), katana (1.9.0), tlsx (1.5.2) and ffuf, and they are untested: a template meeting a different tool version than it was written for is behind most of the bugs in STATUS.md.

```bash
# ProjectDiscovery tools (tested with Go 1.27; naabu also needs libpcap-dev)
for m in subfinder/v2@v2.17.0 dnsx@v1.3.1 naabu/v2@v2.7.0 httpx@v1.13.0 katana@v1.8.0 \
         nuclei/v3@v3.11.1 tlsx@v1.4.0 alterx@v0.1.0 asnmap@v1.2.0 urlfinder@v0.0.3; do
  go install -v "github.com/projectdiscovery/$m"
done
nuclei -ut                                                   # nuclei's templates

# other Go tools
go install -v github.com/ffuf/ffuf/v2@v2.3.0
go install -v github.com/d3mondev/puredns/v2@v2.1.1          # resolves through massdns
go install -v github.com/lc/gau/v2@v2.2.4
go install -v github.com/owasp-amass/amass/v5@v5.1.3
go install -v github.com/BishopFox/jsluice/cmd/jsluice@v0.0.0-20240110145140-0ddfab153e06

# Rust and Python
cargo install dalfox --version 3.3.0
pipx install "arjun==2.2.7"
pipx install "wafw00f==2.4.2"
pipx install "waymore==8.9"
pipx install "git+https://github.com/laramies/theHarvester@4.11.1"   # the last release that runs on Python 3.12

# from Ubuntu's repositories (22.04)
sudo apt install feroxbuster nmap sqlmap

# from source, or as a release binary:
#   massdns     https://github.com/blechschmidt/massdns        (puredns's resolver)
#   trufflehog  https://github.com/trufflesecurity/trufflehog  (3.99.9)
```

dnsReaper has no package to install: it runs from a checkout, started by a one-line command on your PATH.

```bash
git clone https://github.com/punk-security/dnsReaper && cd dnsReaper && git checkout 2.0.3
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt "setuptools<81"     # its google-cloud-dns needs pkg_resources
printf '#!/bin/sh\nexec "%s/.venv/bin/python" "%s/main.py" "$@"\n' "$PWD" "$PWD" > ~/.local/bin/dnsreaper
chmod +x ~/.local/bin/dnsreaper
```

The wordlists are not part of the download:

```bash
git clone --depth 1 https://github.com/danielmiessler/SecLists.git wordlists/SecLists
git clone --depth 1 https://github.com/six2dez/OneListForAll.git wordlists/OneListForAll
mkdir -p wordlists/dns
wget -O wordlists/dns/resolvers-trusted.txt \
     https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt
```

- Go puts its binaries in `$(go env GOPATH)/bin`, usually `~/go/bin`. **The ProjectDiscovery `httpx` must come before the Python package of the same name on your PATH**, or no live host is ever found.
- A missing tool is reported and skipped. A missing wordlist is not, and the fuzzers fail on it. `arsenal doctor` tells you which is which.
- dnsReaper prints no version, so `arsenal doctor` cannot check which one you have.
- Optional: xnLinkFinder (`pipx install xnlinkfinder==8.2`; disabled by default in `config/tools.yaml`), graphw00f (a clone of https://github.com/dolevf/graphw00f with its `main.py` on PATH as `graphw00f`), and the `claude` CLI for `arsenal triage`.

## Quick start

```bash
arsenal init acme --domain acme.com --cidr 203.0.113.0/24    # --tracker <xlsx> is optional
nano ~/engagements/acme/scope.yaml                           # out-of-scope targets, github_org, ai.allowed
arsenal run acme --profile standard                          # the full pipeline
arsenal status acme                                          # stage progress and asset counts
arsenal sync acme                                            # recon status into the Excel tracker
```

`scope.yaml` is the file everything is checked against. This is what `arsenal init` writes:

```yaml
# Engagement scope — EVERYTHING is checked against this before any tool runs.
domain: acme.com
github_org:            # optional, e.g. acme-inc (enables trufflehog)

in_scope:
  domains:
    - acme.com
    - "*.acme.com"
  cidrs: ["203.0.113.0/24"]      # bare IPs are OUT of scope unless listed here (or resolved from in-scope domains)

out_of_scope:
  domains: []          # e.g. status.acme.com, third-party SaaS
  cidrs: []

# ports: [80, 443, 8080]  # when the app is not on 80/443, e.g. [3000] for a lab app
rate_limit: 100        # hard ceiling (req/s); profiles may go lower, never higher
# wordlist:            # override the profile wordlist if you want
# resolvers:           # path to a trusted resolvers list

ai:
  allowed: false       # set true ONLY when the client approves AI use

tracker: ""     # path to your Excel tracker for `arsenal sync`
```

Everything lands in `~/engagements/acme/`:

| Path | What it is |
|---|---|
| `recon/` | Raw tool output |
| `recon/js/` | A copy of every script the crawl read |
| `assets.db` | The merged results |
| `candidates/` | URL lists per bug class, for manual testing |
| `recon_report.md`, `recon_report.html` | The report |
| `activity.log` | Every command as it ran |
| `out_of_scope.log` | Everything that was left out as out of scope |

**An application on an address and port** (a lab, an internal host):

```bash
arsenal init lab --domain 172.24.77.67 --ports 3000
arsenal run lab --profile quick
```

The scope's `domain` may be an address; it is then the target itself, and the passive stage is skipped. `ports` names the ports that are scanned instead of naabu's top 1,000; without it an application on port 3000 is never found.

## Usage

| Command | What it does |
|---|---|
| `arsenal doctor [--profile P]` | Check tools and their versions, wordlists, resolvers and the profile's nuclei templates |
| `arsenal init NAME --domain D [--cidr C] [--ports N] [--tracker XLSX]` | Create an engagement and its `scope.yaml` |
| `arsenal run NAME` | Run the pipeline |
| `arsenal status NAME` | Show stage progress and asset counts |
| `arsenal candidates NAME` | Regenerate the candidate lists |
| `arsenal report NAME` | Rebuild the report |
| `arsenal burp NAME [--proxy URL] [--list]` | Feed the application's URLs through Burp |
| `arsenal sync NAME` | Write recon status into the Excel tracker |
| `arsenal triage NAME` | Have Claude Code rank targets and suggest tests |
| `arsenal update` | Update the tools installed with pdtm and the nuclei templates |
| `arsenal version` | Print the version |

Options of `arsenal run`:

| Option | Meaning |
|---|---|
| `--profile, -p` | `quick`, `standard` (the default), `deep` or `stealth` |
| `--stage, -s` | Run one stage only |
| `--tool` | Run only this tool inside the stage it belongs to; `--stage` may be left out; may be repeated |
| `--force` | Run stages again even when they are done |
| `--dry-run` | Print the commands without running them. Nothing is stored and no stage is marked, so the real run is not skipped |

`arsenal run` exits with code 1 when a stage ends with nothing usable. [How a run progresses](docs/guide.md#how-a-run-progresses) has the detail, including what happens when a target stops answering.

## Profiles

A profile sets the request rate, threads, wordlist, crawl depth (`katana_depth`), fuzz depth (`fuzz_depth`: how deep feroxbuster recurses; ffuf never recurses), a time ceiling per tool (`caps`) and which nuclei templates the scan stage runs (`nuclei.templates`; `nuclei.exclude` takes folders out). They live in `config/profiles.yaml`.

| Profile | Requests per second | Threads | Wordlist | Crawl depth | Fuzz depth | nuclei templates |
|---|---|---|---|---|---|---|
| `quick` | 150 | 40 | onelistforallmicro | 2 | 1 | exposures, misconfiguration, technologies (about 2,900 templates) |
| `standard` | 100 | 25 | raft-medium-words | 4 | 2 | quick's, plus vulnerabilities, miscellaneous, cnvd, exposed-panels, default-logins, takeovers (about 6,000) |
| `deep` | 80 | 20 | raft-large-words | 5 | 4 | all of `http/`, minus token-spray, credential-stuffing and osint (about 10,900) |
| `stealth` | 15 | 5 | onelistforallmicro | 2 | 1 | the same as quick; no scanners or fuzzers |

- The engagement's `rate_limit` is a hard ceiling that no profile can exceed.
- `stealth` skips every tool that sends traffic to the target.
- `arsenal doctor --profile P` counts the templates the profile selects on your machine.

## Scope and safety

- `scope.yaml` is checked before any host, IP or URL is touched: when it enters the store, and again each time a later stage builds a list from what is stored (the scripts to read, the hosts to fuzz and scan, the candidate lists, the Burp feed). Out-of-scope items go to `out_of_scope.log` and are never scanned.
- A bare IP address is out of scope unless it is in `in_scope.cidrs`, it is the address the engagement is scoped to, or arsenal resolved it from an in-scope domain.
- A nuclei template that sends a request to a host other than the target is not run. `arsenal doctor` says how many there are in a profile's set, and each scan writes the list to `recon/nuclei_left_out.txt`. A finding matched outside the scope is not stored.
- A redirect is followed only to an address the scope covers, and that address becomes a live host of its own. One that leaves the scope is not requested; the report lists it under *Redirects* with where it points, so it can be added to `scope.yaml` if the programme allows it.
- The crawler is given the live hosts only, and stays on them. (Its own default is to follow what it finds on the whole root domain.)
- **The headless crawl is a browser, and that part is not held.** It loads whatever an in-scope page references — a script, a font, an embed on another host — and follows a page's redirects, as a visitor's browser does. arsenal checks the hosts it hands out and every address it stores, not what the browser is made to load.
- A dry run stores nothing and marks no stage.
- Every tool that sends traffic is held to the engagement's `rate_limit` by its own limiter. For nuclei that is the average of a run (26–29 requests a second under a limit of 30, measured on a local server) and not every ten seconds: one ten-second window reached 33. For a programme that counts each second, set `rate_limit` below the programme's limit.
- A target that stops answering is left alone: the stage stops and is marked failed.
- A tool that hits its time limit is killed together with its whole process group.
- A secret is stored by kind and location, never by value: in a script, or in what a nuclei finding extracted.
- The report starts with **Look at these first**: what the run found that is worth a person's attention, by class — vulnerabilities, exposed credentials and files, directory listings, secrets in code, XSS, takeovers, sensitive paths.

More on this in the guide: [Scope](docs/guide.md#scope).

## Integrations

| Command | What it does | Needs |
|---|---|---|
| `arsenal burp NAME` | Sends the application's own URLs through Burp's proxy, so its site map is filled before manual work. `--list` prints the URLs and sends nothing | Burp's listener (see below) |
| `arsenal sync NAME` | Sets Recon rows to *In Progress* and adds evidence paths in the tracker. Never changes Status=Pass/Fail or Severity, and keeps the previous file as `<name>.bak.xlsx` | `tracker:` in `scope.yaml` |
| `arsenal triage NAME` | Claude Code ranks targets and suggests tests from summarised recon | `ai.allowed: true` and the `claude` CLI |

**Burp from WSL:** in the default NAT mode, Burp on Windows is not on `127.0.0.1`. Bind Burp's listener to the Windows host's address on the WSL network (the default route's gateway; `arsenal burp` names it when nothing gets through), let it through the Windows firewall, and pass `--proxy http://<that address>:8080`.

## Configuration

`config/tools.yaml` holds every command as a template with placeholders (`{target}`, `{outfile}`, `{rate}`, `{wordlist}`, …). Change flags there without touching code. To add a tool, add an entry there and, if its output format is new, a parser in `arsenal/parsers.py`.

Optional keys per tool:

| Key | Meaning |
|---|---|
| `sends_traffic: true` | Touches the target: `stealth` skips it, and it is not started once the target stopped answering |
| `validated_with: "3.11.1"` | The version this template and its parser were checked against on a real target; `arsenal doctor` compares, `arsenal run` warns when they differ |
| `version_args: ["--version"]` | How to ask the tool its version (default `-version`) |
| `stats: true` | The tool prints a JSON progress line; the last one is kept with the result, and failed requests are reported (nuclei `-stats`) |
| `expect_output: true` | The tool never comes back empty from a target it can work with, so exit 0 with an empty file is a warning |
| `ok_exit_codes: [0, 1]` | Exit codes that count as success (scanners exit 1 on findings); accepted only when output was written |
| `disabled: "<reason>"` | Skip the tool and print the reason on every run |

A template containing `>`, `<` or `|` runs through a shell; quote substituted paths in those (`'{infile}'`). Every other template runs without one.

The profiles are in `config/profiles.yaml`.

## Tests

```bash
cd ~/pentestArsenal
python3 -m unittest discover -s tests -p 'test_*.py'
```

297 tests. Some of them run the real `tools.yaml` commands against a throwaway web server on 127.0.0.1; they are skipped when their tool is not on PATH.

## Project layout

```
pentestArsenal/
├── arsenal/        # the package: cli, scope, store, runner, pipeline, candidates, parsers, report, integrations, versions, web
├── config/         # tools.yaml, profiles.yaml: edit these
├── docs/           # guide.md, arsenal-overview.html
├── templates/      # your custom nuclei templates
├── tests/          # python3 -m unittest discover -s tests -p 'test_*.py'
├── wordlists/      # not included; see "What else it needs"
├── README.md       # this page
├── STATUS.md       # what works, what was fixed, what is not verified
└── ROADMAP.md      # where it is going
```

## Status

v1.5.1. The five stages have run end to end on two real targets: a classic multi-page site (testasp.vulnweb.com) and a single-page app on an IP address and port (OWASP Juice Shop). Most command templates and parsers have been checked against real tool output on those runs; the exceptions are listed in the roadmap.

On 13 Dec the other three profiles ran for the first time and showed gaps in the scope guard. They are closed in v1.5.1 ([STATUS.md](STATUS.md) section 4.5), which has run once through every stage on a lab built for it, and not yet on a real site.

Not everything is verified yet. Only the `quick` profile has run on a target, and `arsenal triage` has not run with AI enabled. The full list is in [Not verified yet](ROADMAP.md#not-verified-yet); what works today is in [STATUS.md](STATUS.md).
