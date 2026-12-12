# arsenal — recon & enumeration orchestrator

A scope-aware Python tool that drives the recon/enumeration stage of a web-app
pentest using the tools you install yourself. It runs overlapping tools side by
side, merges and de-duplicates their results (tagging each asset with the tool
that found it), enforces the engagement scope before any tool touches a target,
logs every command, and produces candidate lists for manual testing.

**It does recon through light scanning. It does not auto-exploit.** sqlmap,
ghauri, SSTImap, etc. stay in your hands.

**State of the project (v1.5.0).** The pipeline has run end to end on two real
targets, every command template and output parser has been checked against real
tool output, and `arsenal doctor` checks that the tools you have are the versions
they were checked with. What that showed, and what is still not verified, is in
[STATUS.md](STATUS.md); where it is going is in [ROADMAP.md](ROADMAP.md).

**A result of "nothing" is only as good as what the tool said about it.** v1.5
tells the three apart: a tool that ran and found nothing says `nothing found`; a
tool whose requests failed says how many; and a stage is not reported as done when
its target stopped answering.

**The project as one page of pictures:**
[Where arsenal sits in a pentest, what is built, and where it stands](docs/arsenal-overview.html)
— the phases of a pentest with arsenal's part marked, the pipeline with every
tool coloured by how far it is proven, and the version timeline. One file, no
dependencies; open it in any browser.

## Install (inside WSL, or any Linux)

Unpack the folder and do an **editable install** (keeps the wordlist and config
paths pointing at this folder):

```bash
cd pentestArsenal
pip install -e .               # tested on Python 3.12; deps: typer, rich, pyyaml, openpyxl
arsenal doctor                 # every tool: present, and of the version it was validated with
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
pipx install "git+https://github.com/laramies/theHarvester@4.11.1"   # 4.11.1 is the last release that runs on Python 3.12
# from Ubuntu's repositories (22.04)
sudo apt install feroxbuster nmap sqlmap
# built from source, or taken as a release binary:
#   massdns     https://github.com/blechschmidt/massdns              (puredns's resolver)
#   trufflehog  https://github.com/trufflesecurity/trufflehog        (3.99.9)
```

**dnsReaper has no package to install** — it runs from a checkout. Give it its own
environment and put a one-line command named `dnsreaper` on your PATH:

```bash
git clone https://github.com/punk-security/dnsReaper && cd dnsReaper && git checkout 2.0.3
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt "setuptools<81"    # its google-cloud-dns needs pkg_resources
printf '#!/bin/sh\nexec "%s/.venv/bin/python" "%s/main.py" "$@"\n' "$PWD" "$PWD" > ~/.local/bin/dnsreaper
chmod +x ~/.local/bin/dnsreaper
```

It prints no version, so `arsenal doctor` cannot check which one you have.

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
fail on it). `arsenal doctor` tells you which is which before you start, and how
the versions you have compare with the ones above.

## First run

```bash
arsenal doctor                           # check tools and their versions, wordlists, resolvers
arsenal init acme --domain acme.com --cidr 203.0.113.0/24     # --tracker <xlsx> is optional
# >>> edit ~/engagements/acme/scope.yaml  (out-of-scope, github_org, ai.allowed) <<<
arsenal run acme --profile standard      # full pipeline
arsenal status acme                      # progress + asset counts
arsenal sync acme                        # push recon status into your Excel tracker
```

Everything lands in `~/engagements/acme/`: `recon/` (raw tool output), `recon/js/`
(a copy of every script the crawl read), `assets.db` (merged results),
`candidates/` (per-bug-class URL lists), `recon_report.md` / `.html`,
`activity.log` (every command as it ran), and `out_of_scope.log`.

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

**One tool, on its own:** `arsenal run acme --stage scan --tool nuclei`. The stage
it belongs to is in the table below (`arsenal run acme --tool ffuf` also works).
Nothing else of that stage runs, and the stage is **not** marked done unless every
tool of it ran: a full run will run the rest, instead of skipping them.

**A target that stops answering is left alone.** Before every tool that sends
traffic to the target, arsenal makes one connection to it. If nothing answers
three times, two seconds apart, the stage stops with
`[discover] STOPPED: 172.24.77.67:3000 no longer accepts connections`, is marked
failed, and nothing more is sent to it. Look at the target before `--force`.

| Stage | Tools (overlapping ones merged) |
|---|---|
| passive | asnmap · subfinder + theHarvester + amass · dnsreaper · gau + waymore + urlfinder · trufflehog (if `github_org`) — the sources run side by side |
| active | alterx→puredns · dnsx · naabu→nmap · httpx |
| crawl | katana (headless; seeded from known endpoints) · four jsluice passes over the scripts |
| discover | ffuf+feroxbuster · arjun (front page + parameterised endpoints) · a directory-listing check · wafw00f · tlsx · graphw00f · wpscan (tech-routed) |
| scan | nuclei (a template set per profile) · dalfox (on every parameterised endpoint) |

**amass v5** works differently from the other tools: `amass enum` has a *collection
engine* (a daemon on port 4000) collect into amass's own database, and `amass subs`
prints the names found. arsenal runs both in order and looks after the engine: it
starts one only when none is running, and stops the one it started. An engine that
was already running is left alone. amass binds port 4000 on **every interface**.

**JS analysis works on a copy.** The crawl stage downloads each script once, at the
engagement's rate, into `recon/js/`, and makes four passes over the copies — so a
pass can be run again without touching the target. `jsluice urls` reports what
looks like a URL — a host, an extension, a parameter. `jsluice-strings` reads the
string literals that are paths of two or more segments, which is how a single-page
app names its API: on Juice Shop the first pass returned 4 chunk imports from a
1.2 MB bundle, the second 59 API paths (`/api/Users`, `/rest/admin`).
`jsluice-methods` pairs a path with the verb a script calls it with (`POST
/rest/user/login`, `PUT /rest/continue-code/apply/`), and `jsluice-secrets` looks
for secrets in the code — of which arsenal stores only the kind and the file, never
the value. xnLinkFinder is disabled in `config/tools.yaml`; the reasons are in the
comment there.

**The directory-listing check** asks the live host for the paths already known to
it that could be a directory, and keeps the ones that answer with a listing — what
it lists, not what it holds: Juice Shop's `/ftp` showed `package.json.bak`,
`encrypt.pyc`, `incident-support.kdbx` and a `quarantine/` folder that no other
tool had mentioned. It downloads nothing from a listing; the interesting names are
for you to ask for by hand.

## Profiles

`quick · standard · deep · stealth` — set rate, threads, wordlist, crawl depth
(`katana_depth`), how deep feroxbuster recurses (`fuzz_depth`; ffuf never
recurses), a ceiling on one run of a tool that can take an hour on a large target
(`caps`), and **which nuclei templates the scan stage runs**. Edit
`config/profiles.yaml` to tune.

nuclei's templates are folders under its templates directory
(`nuclei.templates`; `nuclei.exclude` takes folders out):

| Profile | Templates | By the count on one host (Juice Shop) |
|---|---|---|
| quick, stealth | exposures, misconfiguration, technologies | ~2,900 templates; 186 s at 30 req/s; 13 findings |
| standard | those, and vulnerabilities, miscellaneous, cnvd, exposed-panels, default-logins, takeovers | ~6,000 templates; never yet run on a target through arsenal |
| deep | all of `http/`, minus token-spray, credential-stuffing and OSINT | ~10,900 templates; not timed |

A profile without a `nuclei` section gets nuclei's automatic mode (`-as`), which is
technology-driven: on an application built to be vulnerable it named the product
and stopped. `arsenal doctor` counts the templates the profile selects on your
machine.

**stealth** runs passive + light active only and skips every scanner and fuzzer.
The engagement `rate_limit` in `scope.yaml` is a hard ceiling no profile can
exceed.

**What a nuclei result is called.** An `info` result is recon, not a
vulnerability, and it is kept: a technology — the product a host runs — is stored
as `tech`, every other `info` as `info`, one row per missing security header. A
finding with a severity from low to critical is `vuln`. Each names the host as the
URL it was found on (`@ http://172.24.77.67:3000`).

Two things to know about what a profile does *not* change:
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
resolved it itself from an in-scope domain — and an address it resolved stays in
scope for the rest of the engagement, across runs. An IP-literal URL harvested from
public archives is therefore dropped, never scanned.

Candidate lists also leave out what no tester can work with: real-time transport
handshakes (`socket.io/` polling: a new URL per poll), static files, and archive junk.

If a tool hits its time limit, the runner kills the tool's whole process group, so
no scanner keeps sending traffic after the stage has moved on.

## Reading the output: nothing found, or failed?

A failed tool is never shown as `+0 assets`; its real error line is printed. Since
v1.5 the opposite mistake is gone too — a tool that simply found nothing is not
reported as a problem:

- `✓ subfinder (31.4s, nothing found)` — the tool ran, wrote nothing, and said
  nothing wrong.
- `⚠ waymore: no output after 21.2s; stderr → [ ERR ] There was an unexpected
  response from the API` — an error on its stderr. (A line that calls itself a
  warning is not one: gau logs a missing `~/.gau.toml` on every run.)
- `nuclei: +11 finding(s) on 1 host(s): 10 info, 1 tech — 65 error(s) on 5553
  request(s)` — nuclei counts its own requests. One failed request in ten is a
  warning (`the scan is incomplete`); and "nothing found" together with failed
  requests is reported as such, never as `nothing found`. Without that count a
  target that drops the scanner — or a WAF that tarpits it — looks exactly like a
  clean scan: nuclei exits 0 and says nothing.
- `[active] FAILED: no name in scope resolves (taarget.com): check the spelling,
  and that DNS works from here` — the active stage stops there, instead of
  reporting naabu, dnsx and httpx for writing nothing.

## Optional integrations

- `arsenal burp acme` — feed the application's own URLs through Burp so the site
  map fills before manual work: every live host, every URL in the store that is an
  endpoint of the application, and the candidate lists — not archive junk, payloads
  or static files (67 of the 141 stored URLs on Juice Shop were left out). One
  plain GET per URL,
  always through the proxy (`no_proxy` does not bypass it), no faster than the
  engagement's rate. A 4xx from the target counts as fed: Burp has it.
  `--list` prints the URLs and sends nothing, to review them or to replay them
  from somewhere Burp is reachable.
  **From WSL in the default NAT mode Burp on Windows is not on 127.0.0.1.** Bind
  Burp's listener to the Windows host's address on the WSL network — the default
  route's gateway; `arsenal burp` names it when nothing gets through — let it
  through the Windows firewall, and pass `--proxy http://<that address>:8080`.
  A listener bound to loopback on Windows cannot be reached from WSL at all.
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
| `sends_traffic: true` | touches the target; `stealth` skips it, and it is not started once the target stopped answering |
| `validated_with: "3.11.1"` | the version this template and its parser were checked against on a real target; `arsenal doctor` compares, `arsenal run` warns before the first stage when they differ |
| `version_args: ["--version"]` | how to ask the tool its version (default `-version`) |
| `stats: true` | prints a JSON progress line on stderr; the last one is kept with the result and requests that failed are reported (nuclei `-stats`) |
| `expect_output: true` | never comes back empty from a target it can work with, so exit 0 + an empty file is reported as a warning. Only for a tool that cannot simply find nothing |
| `ok_exit_codes: [0, 1]` | exit codes that count as success (scanners exit 1 on findings); accepted only when output was written |
| `disabled: "<reason>"` | skip the tool and print the reason on every run |

A template containing `>`, `<` or `|` runs through a shell; quote substituted
paths in those (`'{infile}'`). Every other template runs without one.

## Tests

```bash
cd ~/pentestArsenal
python3 -m unittest discover -s tests -p 'test_*.py'
```

Parser tests use the output shapes of the tool versions pinned above. Seven of
them run the real `tools.yaml` commands — jsluice's four passes, dalfox, and
xnLinkFinder's — against a throwaway web server on 127.0.0.1, each skipped when its
tool is not installed. The tracker sync and the Burp feed are tested against a
generated workbook and a recording proxy, the stages against a real engagement
whose runner only renders commands, and the version check against made-up binaries
and packages.

## Layout

```
pentestArsenal/
├── arsenal/        # package: cli, scope, store, runner, pipeline, candidates, parsers, report, integrations, versions, web
├── config/         # tools.yaml, profiles.yaml  (edit these)
├── tests/          # python3 -m unittest discover -s tests -p 'test_*.py'
├── docs/           # arsenal-overview.html: the project as one page of pictures
├── templates/      # your custom nuclei templates
├── README.md       # this: how to install and use it
├── STATUS.md       # what works, what was fixed, what is not verified
├── ROADMAP.md      # where it is going
└── wordlists/      # not included; see "What else it needs"
```
