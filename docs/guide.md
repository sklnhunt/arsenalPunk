# arsenal — guide

The detail behind the [README](../README.md): how a run progresses, how each stage works, the notes on individual tools, and how to read what arsenal prints.

**Contents:** [Install](#install) · [How a run progresses](#how-a-run-progresses) · [Stages](#stages) · [Reading the output](#reading-the-output-nothing-found-or-failed) · [Integrations](#integrations) · [Scope](#scope)

## Install

Needs Linux or WSL with Python 3.12 (tested) and Go 1.27 (tested); some tools also need
Rust and pipx.

```bash
cd pentestArsenal
pip install -e .          # dependencies: typer, rich, pyyaml, openpyxl
arsenal doctor            # tools, their versions, wordlists, resolvers
```

`arsenal` then works from any directory. Engagements are stored in
`~/engagements/<name>/`; set `ARSENAL_HOME` to put them elsewhere. With an isolated
`pipx install .` instead, also `export ARSENAL_BASE=~/pentestArsenal` so that arsenal
finds `config/` and `wordlists/`.

### The tools

The tools and wordlists are yours to install. **The versions below are the ones
arsenal's command templates and parsers were validated with.** Newer ones exist for
httpx, katana, tlsx and ffuf, and they are untested: a template meeting a different
tool version than it was written for is behind most of the bugs in STATUS.md.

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
pipx install "git+https://github.com/laramies/theHarvester@4.11.1"   # last release for Python 3.12

# from Ubuntu's repositories (22.04)
sudo apt install feroxbuster nmap sqlmap

# from source, or as a release binary:
#   massdns     https://github.com/blechschmidt/massdns        (puredns's resolver)
#   trufflehog  https://github.com/trufflesecurity/trufflehog  (3.99.9)
```

dnsReaper has no package to install: it runs from a checkout, started by a one-line
command on your PATH.

```bash
git clone https://github.com/punk-security/dnsReaper && cd dnsReaper && git checkout 2.0.3
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt "setuptools<81"     # google-cloud-dns needs pkg_resources
printf '#!/bin/sh\nexec "%s/.venv/bin/python" "%s/main.py" "$@"\n' "$PWD" "$PWD" > ~/.local/bin/dnsreaper
chmod +x ~/.local/bin/dnsreaper
```

### Wordlists

```bash
git clone --depth 1 https://github.com/danielmiessler/SecLists.git wordlists/SecLists
git clone --depth 1 https://github.com/six2dez/OneListForAll.git wordlists/OneListForAll
mkdir -p wordlists/dns
wget -O wordlists/dns/resolvers-trusted.txt \
     https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt
```

- Go puts its binaries in `$(go env GOPATH)/bin`, usually `~/go/bin`.
  **The ProjectDiscovery `httpx` must come before the Python package of the same name
  on your PATH**, or no live host is ever found.
- A missing tool is reported and skipped. A missing wordlist is not, and the fuzzers
  fail on it. `arsenal doctor` tells you which is which.
- dnsReaper prints no version, so `arsenal doctor` cannot check which one you have.
- Optional: xnLinkFinder (`pipx install xnlinkfinder==8.2`; disabled by default in
  `config/tools.yaml`) and the `claude` CLI for `arsenal triage`.

## How a run progresses

arsenal runs the stages in order: `passive → surface → active → crawl → discover → scan`. Afterwards it writes the candidate lists and the report.

- **Resuming.** A completed stage is skipped on the next run, so an interrupted run continues where it stopped. A stage that was stopped or killed mid-run is left as `running`; the next run says so and runs it again.
- **A stage with nothing usable is marked failed** (for example `active` finding no live host), so it is not skipped, and `arsenal run` exits with code 1. A script can tell a real failure from a clean pass by that exit code.
- **One stage, or one tool.** `--stage` runs one stage. `--tool` runs only what was named, on what the stage already knows: `--stage discover --tool ffuf` fuzzes without arjun, wafw00f or the rest, which is how a stage is finished by hand after a tool or its target failed midway. The stage is **not** marked done unless every tool of it ran; a full run then runs the rest, instead of skipping them.
- **Parallel hosts.** Content discovery runs one scheduler task per live host. `workers` in the profile (or `--workers N`) bounds it, and the engagement's rate ceiling is divided between the workers. A host whose target goes down fails its task and sets the stage's cancel signal; the other tasks stop at their next tool. Task starts and finishes are recorded in the store's `tasks` and `events` tables.
- **`--dry-run` prints the commands and writes nothing.** No tool runs, nothing is filed, and no stage is marked, so the real run that follows is not skipped. Until 13 Dec a dry run marked its stage done.
- **A target that stops answering is left alone.** Before every tool that sends traffic to the target, arsenal makes one connection to it. If nothing answers three times, two seconds apart, the stage stops with `[discover] STOPPED: 172.24.77.67:3000 no longer accepts connections`, is marked failed, and nothing more is sent to it. Look at the target before `--force`.
- **A tool that hits its time limit** is killed together with its whole process group, so no scanner keeps sending traffic after the stage has moved on.

## Stages

### An application on an address and port

The scope's `domain` may be an address. It is then the target itself: in scope from the start, with no names to enumerate. The passive stage is skipped for a private address (public sources hold nothing for it).

`ports` in `scope.yaml` (`ports: [80, 443, 8080]`; ranges like `3000-3010` are allowed) names the ports naabu scans **instead of its top 1,000**. Without it an application on port 3000 is never found. httpx then probes the ports naabu found open — or, under `stealth`, which skips naabu, the named ports themselves.

### active: a name on a CDN

A name whose CNAME chain ends in a CDN's domain resolves to the CDN's address, not the target's, and a port found open there is the CDN's. arsenal reads the chain from dnsx's records and leaves the name out of naabu's list — with every name that shares one of its addresses — and nmap never sees a port on that address, also one an earlier run stored. httpx still asks the name for web pages, on 80 and 443 or on the ports `scope.yaml` names. The run says so:

- `naabu: 3 name(s) served through a CDN — their address is the CDN's, not the target's — are not port-scanned, and nmap is not run on them: a.example.com (edgekey.net), b.example.com (akamaiedge.net), c.example.com (the same address as one of them). httpx still asks them for web pages (ports 80,443)`

An apex name cannot have a CNAME record, so one that is served through a CDN is recognised only when it shares an address with a name that has a chain. The list of CDNs is a constant in `arsenal/pipeline.py` (`_CDN`).

### passive: amass v5

**amass v5** works differently from the other tools: `amass enum` has a *collection engine* (a daemon on port 4000) collect into amass's own database, and `amass subs` prints the names found. arsenal runs both in order and looks after the engine: it starts one only when none is running, and stops the one it started. An engine that was already running is left alone. amass binds port 4000 on **every interface**.

### surface: external intelligence (no target traffic)

The `surface` stage asks third parties about the scope: Shodan and Censys by domain,
CIDR and target address, Google dork queries built from the in-scope domain names, and
GitHub code search. None of these sends a request to the target, so `stealth` keeps
them. Keys are optional and live in `~/.config/arsenal/keys.yaml` (or `ARSENAL_KEYS`);
`arsenal doctor` shows which providers have one. A missing key skips that provider.
The dork list is written to `recon/dorks.txt` either way, and with a Google key the
queries are also run. Responses are cached under `recon/surface/cache/` so a later run
does not spend the same API credits.

Censys uses the **Platform API** with a Personal Access Token and
`Authorization: Bearer`; search requires an `organization_id`. Without one the provider
is skipped (the Platform search endpoint returns 403). The legacy API ID/secret is still
accepted.

API calls are throttled to the providers' limits — Shodan one request a second, Censys
25 a second, GitHub code search one every six seconds. A run also has a query budget per
provider (`limits` in `keys.yaml`); Censys `tier` sets a conservative default (free and
starter 5, search 20, core 50) and caps any explicit budget. A cached answer does not
use that budget.

External data is a lead, not a scope grant. A hostname from a provider is stored only
when `scope.yaml` covers it, and a service/port only when the scope already covers its
address (an in-scope CIDR, the engagement's own address, or an address arsenal
resolved). A third party's attribution does not add an address to the scope. GitHub
code hits store the repository and path, not the matched fragment, and the report has
an *External intelligence* section that labels the material as leads.

On 19 December the surface stage ran against real Shodan and GitHub keys. GitHub code
search now skips privacy, dataset and documentation paths and counts repeated hits
once; the first run was dominated by those paths.

### crawl: JavaScript analysis

**JS analysis works on a copy.** The crawl stage downloads each script once, at the engagement's rate, into `recon/js/`, and makes four passes over the copies — so a pass can be run again without touching the target. `jsluice urls` reports what looks like a URL — a host, an extension, a parameter. `jsluice-strings` reads the string literals that are paths of two or more segments, which is how a single-page app names its API: on Juice Shop the first pass returned 4 chunk imports from a 1.2 MB bundle, the second 59 API paths (`/api/Users`, `/rest/admin`). `jsluice-methods` pairs a path with the verb a script calls it with (`POST /rest/user/login`, `PUT /rest/continue-code/apply/`), and `jsluice-secrets` looks for secrets in the code — of which arsenal stores only the kind and the file, never the value. xnLinkFinder is disabled in `config/tools.yaml`; the reasons are in the comment there.

**An address whose port does not match its scheme is not asked for** — `https://host:80/…`, `http://host:443/…`, as the archives spell some: `js analysis: 67 address(es) whose port does not match their scheme are left out`. Its failure is not counted against the host. Three addresses in a row that cannot be fetched end the stage only if the host itself has stopped answering; otherwise the run says `3 address(es) in a row could not be fetched, but host still accepts connections: going on`.

### discover: a host that refuses the fuzzer

A CDN can refuse a fuzzer's client on sight and answer every path the same way, and the fuzzer's own calibration then turns each answer into no answer: `+0 paths found`, after the whole wordlist. So before ffuf or feroxbuster is given its list, it asks once for the front page with its own client (`refusal_check` in `config/tools.yaml`). When that is refused — not a 2xx and not a 3xx — where httpx was not, the fuzzer is not run on that host:

- `ffuf: not run on https://shop.example.com: the target answers its request for the front page with 403, where httpx was answered 200. Every path would read the same, and ffuf's own calibration would report it as 0 paths found`

A front page that refuses httpx the same way is no refusal of the fuzzer, and the fuzzer runs. A dry run makes no request. The check is one request: a refusal that comes only after a hundred is not seen.

### discover: what counts as a hit

Content discovery (ffuf, feroxbuster) stores a hit only when it is an endpoint: a success, redirect, 401 or 403, with a body, and not a traversal payload. 404 and 400 pages and 500s from a broken front page are dropped. The raw tool output keeps everything.

**The directory-listing check** asks the live host for the paths already known to it that could be a directory, and keeps the ones that answer with a listing — what it lists, not what it holds: Juice Shop's `/ftp` showed `package.json.bak`, `encrypt.pyc`, `incident-support.kdbx` and a `quarantine/` folder that no other tool had mentioned. It downloads nothing from a listing; the interesting names are for you to ask for by hand.

**arjun looks for parameters on the front page and then on up to 25 parameterised endpoints already known for that host.** On both real targets the front page alone gave nothing — a 500 on one, and a single-page app's index takes no parameters by construction — while on the SPA's API it found 27, including a hidden `new` on `/rest/user/change-password?current=`.

### scan: what a nuclei result is called

An `info` result is recon, not a vulnerability, and it is kept: a technology — the product a host runs — is stored as `tech`, every other `info` as `info`, one row per missing security header. A finding with a severity from low to critical is `vuln`. Each names the host as the URL it was found on (`@ http://172.24.77.67:3000`).

**Templates that would ask another host are not run.** A few of the shipped templates send a request somewhere other than the target: a token found on the target is checked with Slack or GitHub, a tenant lookup goes to Microsoft. arsenal reads the profile's templates before every scan, leaves those out, and writes the list to `recon/nuclei_left_out.txt` — 17 under `quick`, 18 under `standard`, 19 under `deep` on a checkout of December 2026. `arsenal doctor` counts them for a profile. The read is of the template's text, for a host written out in it; a template that assembles the host at run time is not seen. A finding whose `matched-at` is outside the scope is dropped when the results are filed, and is not in the report.

**What a finding extracts is stored by name, not by value.** A credential-disclosure template writes the key it found into its result. arsenal stores `API_key=<value not stored>` — the name of what was found and where — and does the same for anything else shaped like a key. `arsenal report` goes through rows that an earlier version stored as they came, and redacts them too. The tool's own file, `recon/nuclei.out`, is not rewritten: treat it as sensitive and do not paste it into a report.

A profile without a `nuclei` section gets nuclei's automatic mode (`-as`), which is technology-driven: on an application built to be vulnerable it named the product and stopped. There the whole of `http/` is read for templates that leave the target (about 850, most of them in folders no profile selects). `arsenal doctor` counts the templates the profile selects on your machine.

## Reading the output: nothing found, or failed?

A failed tool is never shown as `+0 assets`; its real error line is printed. Since v1.5 the opposite mistake is gone too — a tool that simply found nothing is not reported as a problem:

- `✓ subfinder (31.4s, nothing found)` — the tool ran, wrote nothing, and said nothing wrong.
- `⚠ waymore: no output after 21.2s; stderr → [ ERR ] There was an unexpected response from the API` — an error on its stderr. (A line that calls itself a warning is not one: gau logs a missing `~/.gau.toml` on every run. Nor is a line that explains a notation: dnsReaper prints its legend on every run.)
- `✓ gau (62.9s, nothing found; 1 source did not answer: alienvault)` — an archive source found nothing, and names which of its own sources did not answer. That is not a failure of the tool — a name with nothing archived has one or two — so it stays `nothing found`. It is a warning when the source has stored addresses in this engagement before: `⚠ gau: wrote nothing in 233.3s, and 46,702 address(es) of this engagement were gau's on an earlier run: it may have been refused by its sources. Its stderr is in activity.log`.
- `ffuf: not run on https://shop.example.com: the target answers its request for the front page with 403, where httpx was answered 200. …` — the fuzzer was refused before it was given its list ([discover](#discover-a-host-that-refuses-the-fuzzer)).
- `naabu: 3 name(s) served through a CDN — their address is the CDN's, not the target's — are not port-scanned, and nmap is not run on them: …` — ([active](#active-a-name-on-a-cdn)).
- `nuclei: +11 finding(s) on 1 host(s): 10 info, 1 tech — 65 error(s) on 5553 request(s) by nuclei's count` — the count is nuclei's own. One failed request in ten is a warning (`the scan is incomplete`); and "nothing found" together with failed requests is reported as such, never as `nothing found`. Without that count a target that drops the scanner — or a WAF that tarpits it — looks exactly like a clean scan: nuclei exits 0 and says nothing. **Do not divide it by the time to get the rate.** nuclei counts more requests than the target receives — for every 100 it counted, a local server received 84 with the `standard` set and 63 with `deep` — and its limiter holds the average of a run, not each ten seconds: 28.8 a second on the wire under `-rl 30` with `standard`, and one ten-second window at 33.2. For a programme that counts every second, set `rate_limit` below the programme's limit.
- `[active] FAILED: no name in scope resolves (taarget.com): check the spelling, and that DNS works from here` — the active stage stops there, instead of reporting naabu, dnsx and httpx for writing nothing.
- `nuclei: 18 template(s) of the set are not run: they send a request to another host (api-iam.intercom.io, api.github.com, api.mapbox.com, api.stackhawk.com, api.stripe.com, …). The list: recon/nuclei_left_out.txt` — said once before every scan; the list names each template and the hosts it asks.
- `nuclei: +81 finding(s) on 5 host(s): 69 info, 12 tech (1 outside the scope dropped)` — the finding in brackets matched on a host that is not the target's. It was not stored.
- `httpx: https://old.example.com redirects to https://vendor.example.net, which the scope does not cover: not followed. Add it to scope.yaml if the programme allows it` — the address was not requested. The report's *Redirects* table lists every redirect with where it points.
- `httpx: following 2 redirect(s) the scope allows`, then `httpx: +2 live web host(s) behind redirects` — an address in scope that a redirect leads to is asked once and becomes a live host of its own, so the later stages work on it.
- `left alone: 7 live host(s) outside the scope: http://a.example.com, http://b.example.com, http://c.example.com, http://d.example.com, http://e.example.com, …` — the store holds hosts the scope no longer covers (the engagement was narrowed after the active stage). No stage touches them.

## Approval-gated validation

The automatic pipeline covers passive, active and light scanning. Anything above
that is a capability with a risk tier and, for intrusive or exploit capabilities, an
approval requirement. The capability registry is in `arsenal/capabilities.py`;
`arsenal capabilities` lists it.

```bash
arsenal request acme --capability validate.sqli \
  --target 'https://app.acme/search?q=1' --param q
arsenal approvals acme
arsenal approve acme req-...
arsenal reject acme req-...
```

`request` checks the scope, records a pending action and runs nothing. `approve`
checks the scope again, runs the one capability through the Runner, and keeps the
command, stdout, stderr and result under `evidence/<task-id>/`. `validate.sqli` is
SQLMap detection only (risk 1, level 2, boolean-based blind) and needs the parameter
to be present in the target URL. The agent layer will submit requests here; a person
still runs `approve`.

## Integrations

### Burp feed

`arsenal burp` feeds the application's own URLs through Burp so the site map fills before manual work: every live host, every URL in the store that is an endpoint of the application, and the candidate lists — not archive junk, payloads or static files (67 of the 141 stored URLs on Juice Shop were left out), and nothing outside the scope. One plain GET per URL, always through the proxy (`no_proxy` does not bypass it), no faster than the engagement's rate. A 4xx from the target counts as fed: Burp has it. `--list` prints the URLs and sends nothing, to review them or to replay them from somewhere Burp is reachable.

**From WSL in the default NAT mode Burp on Windows is not on 127.0.0.1.** Bind Burp's listener to the Windows host's address on the WSL network — the default route's gateway; `arsenal burp` names it when nothing gets through — let it through the Windows firewall, and pass `--proxy http://<that address>:8080`. A listener bound to loopback on Windows cannot be reached from WSL at all.

### Tracker sync

`arsenal sync` sets Recon rows to *In Progress* and adds evidence paths in the tracker. **It never touches Status=Pass/Fail or Severity — those stay yours.** The tracker is rewritten in place; the file as it was before the sync is kept beside it as `<name>.bak.xlsx`.

### AI triage

`arsenal triage` has Claude Code rank targets and suggest tests. **It only runs when `ai.allowed: true` in scope.yaml.** It sends summarised recon (not raw secret values) to the model, so enable it only with client approval.

## Scope

`scope.yaml` is checked before any host, IP or URL is touched. Out-of-scope items are written to `out_of_scope.log` and never scanned. CDN/cloud IPs are scoped by hostname, not range.

A bare IP address is **out of scope unless** it is covered by `in_scope.cidrs`, it is the address the engagement is scoped to (`domain: 172.24.77.67`), or arsenal resolved it itself from an in-scope domain — and an address it resolved stays in scope for the rest of the engagement, across runs. An IP-literal URL harvested from public archives is therefore dropped, never scanned.

**A stored address is checked again wherever a list is built from it.** The crawl takes the scripts to read from the stored URLs, the discover and scan stages take their hosts from the stored live hosts, and the candidate lists and the Burp feed take their URLs from the store; each of them keeps only what the scope allows *today*. So an engagement narrowed after a stage ran — to one of the hosts it first covered — asks for nothing outside the new scope, and says so: `js analysis: 1,078 address(es) outside the scope are left out`.

**What a tool does on its own is held too, as far as it can be.**

- *Redirects.* httpx is run without following any. A 3xx is stored as a `redirect` with the address it points to. arsenal then follows it itself, to that address only: one the scope covers is asked once and becomes a live host of its own (a front end on one name and its API on another); one it does not cover is not requested, and is named in the console and in the report's *Redirects* table. At most three redirects in a row are followed, and each address is asked once.
- *nuclei templates.* A template that would send a request to a host other than the target is left out of the scan (see [scan](#scan-what-a-nuclei-result-is-called)), and a finding matched outside the scope is not stored.
- *The crawler.* katana is given the live hosts only, and each host's own name as its scope, so it navigates nowhere else. Until v1.5.1 its scope was the root domain of each host, and on 13 Dec the crawl of an engagement narrowed to five hosts reported 1,538 addresses on 26 other hosts of that domain.
- *Port scans.* A name served through a CDN is not port-scanned, and nmap is not run on the CDN's address (see [active](#active-a-name-on-a-cdn)).

**The headless crawl is a browser, and that is not held.** A page's own references are requested wherever they live — a script, a font, an embed on another host — and a redirect from an in-scope page is followed to wherever it leads. That is what any visitor's browser does; the crawler has no option against it in headless mode, and it does not report those requests. arsenal checks the hosts it hands out and every address it stores, not what the browser is made to load. It has been looked at and **left as it is** (14 Dec): holding it would take a filtering proxy in front of the browser, which would also change what the crawl sees. On a programme that counts a plain GET to an out-of-scope host, that matters — the JavaScript passes can be run on their own with `--tool` ([ROADMAP.md](../ROADMAP.md)).

Candidate lists also leave out what no tester can work with: real-time transport handshakes (`socket.io/` polling: a new URL per poll), static files, and archive junk.
