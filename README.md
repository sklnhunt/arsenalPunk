# arsenal — recon & enumeration orchestrator

A scope-aware Python tool that drives the recon/enumeration stage of a web-app
pentest using the tools you install yourself. It runs overlapping tools side by
side, merges and de-duplicates their results (tagging each asset with the tool
that found it), enforces the engagement scope before any tool touches a target,
logs every command, and produces candidate lists for manual testing.

**It does recon through light scanning. It does not auto-exploit.** sqlmap,
ghauri, SSTImap, etc. stay in your hands.

**State of the project (v1.4.0).** The pipeline has run end to end on two real
targets, and every command template and output parser has been checked against
real tool output. What that showed, and what is still not verified, is in
[STATUS.md](STATUS.md); where it is going is in [ROADMAP.md](ROADMAP.md).

## Install (inside WSL, or any Linux)

Unpack the folder and do an **editable install** (keeps the wordlist and config
paths pointing at this folder):

```bash
cd pentestArsenal
pip install -e .               # tested on Python 3.12; deps: typer, rich, pyyaml, openpyxl
arsenal doctor                 # lists every tool and wordlist arsenal needs, and marks what is missing
```

`arsenal` then works from any directory; engagements are stored in
`~/engagements/<name>/` (override with `ARSENAL_HOME`).

> If you prefer an isolated `pipx install .`, set the base dir so it can find
> `config/` and `wordlists/`:
> `export ARSENAL_BASE=~/pentestArsenal` (add it to your `~/.bashrc`).
> `arsenal doctor` prints the base dir it resolved, so you can confirm.

### What else it needs

arsenal is only the orchestrator: the tools and the wordlists are yours to
install. **The versions below are the ones its templates and parsers were
validated with.** Newer ones exist for httpx (1.13.1), katana (1.9.0), tlsx (1.5.2)
and ffuf, and they are untested: a command template meeting a different tool
version than it was written for is the cause of most of the bugs in STATUS.md.

```bash
# ProjectDiscovery tools (tested with Go 1.27; naabu also needs libpcap-dev)
for m in subfinder/v2@v2.17.0 dnsx@v1.3.1 naabu/v2@v2.7.0 httpx@v1.13.0 katana@v1.8.0 \
         nuclei/v3@v3.11.1 tlsx@v1.4.0 alterx@v0.1.0 asnmap@v1.2.0 urlfinder@v0.0.3; do
  go install -v "github.com/projectdiscovery/$m"
done
nuclei -ut                                                    # nuclei's templates
# other Go tools
go install -v github.com/ffuf/ffuf/v2@v2.3.0
go install -v github.com/d3mondev/puredns/v2@v2.1.1           # resolves through massdns
go install -v github.com/lc/gau/v2@v2.2.4
go install -v github.com/owasp-amass/amass/v5@v5.1.3
go install -v github.com/BishopFox/jsluice/cmd/jsluice@v0.0.0-20240110145140-0ddfab153e06
# Rust and Python
cargo install dalfox --version 3.3.0
pipx install "arjun==2.2.7"
pipx install "wafw00f==2.4.2"
pipx install "waymore==8.9"
# from Ubuntu's repositories (22.04)
sudo apt install feroxbuster nmap sqlmap
# built from source, or taken as a release binary:
#   massdns     https://github.com/blechschmidt/massdns              (puredns's resolver)
#   trufflehog  https://github.com/trufflesecurity/trufflehog        (3.99.9)
```

Go puts its binaries in `$(go env GOPATH)/bin`, usually `~/go/bin`. **The
ProjectDiscovery `httpx` must come before the Python package of the same name on
your PATH**, or no live host is ever found.

Optional: xnLinkFinder (`pipx install xnlinkfinder==8.2`; it is disabled, see
`config/tools.yaml`), graphw00f (a clone of https://github.com/dolevf/graphw00f
with its `main.py` on PATH as `graphw00f`), and the `claude` CLI for
`arsenal triage`.

Wordlists are not part of the download. The profiles and tools use these three:

```bash
git clone --depth 1 https://github.com/danielmiessler/SecLists.git wordlists/SecLists
git clone --depth 1 https://github.com/six2dez/OneListForAll.git wordlists/OneListForAll
mkdir -p wordlists/dns
wget -O wordlists/dns/resolvers-trusted.txt \
     https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt
```

A missing tool is reported and skipped; a missing wordlist is not (the fuzzers
fail on it). `arsenal doctor` tells you which is which before you start.

## First run

```bash
arsenal doctor                           # check tools, wordlists, resolvers
arsenal init acme --domain acme.com --cidr 203.0.113.0/24     # --tracker <xlsx> is optional
# >>> edit ~/engagements/acme/scope.yaml  (out-of-scope, github_org, ai.allowed) <<<
arsenal run acme --profile standard      # full pipeline
arsenal status acme                      # progress + asset counts
arsenal sync acme                        # push recon status into your Excel tracker
```

Everything lands in `~/engagements/acme/`: `recon/` (raw tool output),
`assets.db` (merged results), `candidates/` (per-bug-class URL lists),
`recon_report.md` / `.html`, `activity.log`, and `out_of_scope.log`.

### An application on an address and port (labs, internal hosts)

```bash
arsenal init lab --domain 172.24.77.67 --ports 3000     # or edit scope.yaml
arsenal run lab --profile quick
```

The scope's `domain` may be an address. It is then the target itself: in scope
from the start, with no names to enumerate. The passive stage is skipped for a
private address (public sources hold nothing for it).

`ports` in `scope.yaml` (`ports: [80, 443, 8080]`; ranges like `3000-3010` are
allowed) names the ports naabu scans **instead of its top 1,000**. Without it an
application on port 3000 is never found. httpx then probes the ports naabu found
open — or, under `stealth`, which skips naabu, the named ports themselves.

A stage that is stopped or killed mid-run is left as `running`; the next run says
so and runs it again.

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
| crawl | katana (headless; seeded from known endpoints) · jsluice (URLs) + jsluice-strings (bare API paths) on JS |
| discover | ffuf+feroxbuster · arjun (front page + parameterised endpoints) · wafw00f · tlsx · graphw00f · wpscan (tech-routed) |
| scan | nuclei · dalfox (on every parameterised endpoint) |

**amass v5** works differently from the other tools: `amass enum` has a *collection
engine* (a daemon on port 4000) collect into amass's own database, and `amass subs`
prints the names found. arsenal runs both in order and looks after the engine: it
starts one only when none is running, and stops the one it started. An engine that
was already running is left alone. amass binds port 4000 on **every interface**.

**JS analysis makes two passes** over each script file. `jsluice urls` reports what
looks like a URL — a host, an extension, a parameter. `jsluice-strings` reads the
string literals that are paths of two or more segments, which is how a single-page
app names its API: on Juice Shop the first pass returned 4 chunk imports from a
1.2 MB bundle, the second the 42 API paths (`/api/Users`, `/rest/admin`).
xnLinkFinder is disabled in `config/tools.yaml`; the reasons are in the comment
there.

## Profiles

`quick · standard · deep · stealth` — set rate, threads, wordlist, crawl depth
(`katana_depth`) and how deep feroxbuster recurses (`fuzz_depth`; ffuf never
recurses). **stealth** runs passive + light active only and skips every scanner and
fuzzer. The engagement `rate_limit` in `scope.yaml` is a hard ceiling no profile
can exceed. Edit `config/profiles.yaml` to tune.

Three things to know about what a profile does *not* change:

- nuclei runs in automatic mode (`-as`), which is technology-driven: it detected 5
  technology tags on the first real target and so executed 61 of 7,621 loaded
  templates. Broader template sets per profile are on the roadmap.
- Content discovery stores a hit only when it is an endpoint: a success, redirect,
  401 or 403, with a body, and not a traversal payload. 404 and 400 pages and 500s
  from a broken front page are dropped. The raw tool output keeps everything.
- **arjun looks for parameters on the front page and then on up to 25 parameterised
  endpoints already known for that host.** On both real targets the front page alone
  gave nothing — a 500 on one, and a single-page app's index takes no parameters by
  construction — while on the SPA's API it found 27, including a hidden `new` on
  `/rest/user/change-password?current=`.

## Scope (safety)

`scope.yaml` is checked before any host/IP/URL is touched. Out-of-scope items are
written to `out_of_scope.log` and never scanned. CDN/cloud IPs are scoped by
hostname, not range. Edit in/out domains and CIDRs there.

A bare IP address is **out of scope unless** it is covered by `in_scope.cidrs`, it
is the address the engagement is scoped to (`domain: 172.24.77.67`), or arsenal
resolved it itself from an in-scope domain during the run. An IP-literal URL
harvested from public archives is therefore dropped, never scanned.

Candidate lists also leave out what no tester can work with: real-time transport
handshakes (`socket.io/` polling: a new URL per poll), static files, and archive junk.

If a tool hits its time limit, the runner kills the tool's whole process group, so
no scanner keeps sending traffic after the stage has moved on.

## Optional integrations

- `arsenal burp acme` — feed live hosts + candidate URLs through Burp (default
  `127.0.0.1:8080`) so the site map fills before manual work. One plain GET per
  URL, always through the proxy (`no_proxy` does not bypass it). A 4xx from the
  target counts as fed: Burp has it. **From WSL in the default NAT mode, Burp on
  Windows is not on 127.0.0.1** — pass `--proxy http://<windows-host-ip>:8080` and
  make Burp's listener bind to all interfaces.
- `arsenal sync acme` — set Recon rows to *In Progress* and add evidence paths in
  the tracker. **Never touches Status=Pass/Fail or Severity — those stay yours.**
  The tracker is rewritten in place; the file as it was before the sync is kept
  beside it as `<name>.bak.xlsx`.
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

Parser tests use the output shapes of the tool versions pinned above. Three of
them run the real `tools.yaml` commands for jsluice (both passes) and dalfox
against a throwaway web server on 127.0.0.1, and a fourth runs xnLinkFinder's
command; each is skipped when its tool is not installed. The tracker sync and the
Burp feed are tested against a generated workbook and a recording proxy.

## Layout

```
pentestArsenal/
├── arsenal/        # package: cli, scope, store, runner, pipeline, candidates, report, integrations
├── config/         # tools.yaml, profiles.yaml  (edit these)
├── tests/          # python3 -m unittest discover -s tests -p 'test_*.py'
├── templates/      # your custom nuclei templates
├── README.md       # this: how to install and use it
├── STATUS.md       # what works, what was fixed, what is not verified
├── ROADMAP.md      # where it is going
└── wordlists/      # not included; see "What else it needs"
```
