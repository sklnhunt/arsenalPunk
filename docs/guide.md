# arsenal — guide

The detail behind the [README](../README.md): how a run progresses, how each stage works, the notes on individual tools, and how to read what arsenal prints.

**Contents:** [How a run progresses](#how-a-run-progresses) · [Stages](#stages) · [Reading the output](#reading-the-output-nothing-found-or-failed) · [Integrations](#integrations) · [Scope](#scope)

## How a run progresses

arsenal runs the stages in order: `passive → active → crawl → discover → scan`. Afterwards it writes the candidate lists and the report.

- **Resuming.** A completed stage is skipped on the next run, so an interrupted run continues where it stopped. A stage that was stopped or killed mid-run is left as `running`; the next run says so and runs it again.
- **A stage with nothing usable is marked failed** (for example `active` finding no live host), so it is not skipped, and `arsenal run` exits with code 1. A script can tell a real failure from a clean pass by that exit code.
- **One stage, or one tool.** `--stage` runs one stage. `--tool` runs only what was named, on what the stage already knows: `--stage discover --tool ffuf` fuzzes without arjun, wafw00f or the rest, which is how a stage is finished by hand after a tool or its target failed midway. The stage is **not** marked done unless every tool of it ran; a full run then runs the rest, instead of skipping them.
- **A target that stops answering is left alone.** Before every tool that sends traffic to the target, arsenal makes one connection to it. If nothing answers three times, two seconds apart, the stage stops with `[discover] STOPPED: 172.24.77.67:3000 no longer accepts connections`, is marked failed, and nothing more is sent to it. Look at the target before `--force`.
- **A tool that hits its time limit** is killed together with its whole process group, so no scanner keeps sending traffic after the stage has moved on.

## Stages

### An application on an address and port

The scope's `domain` may be an address. It is then the target itself: in scope from the start, with no names to enumerate. The passive stage is skipped for a private address (public sources hold nothing for it).

`ports` in `scope.yaml` (`ports: [80, 443, 8080]`; ranges like `3000-3010` are allowed) names the ports naabu scans **instead of its top 1,000**. Without it an application on port 3000 is never found. httpx then probes the ports naabu found open — or, under `stealth`, which skips naabu, the named ports themselves.

### passive: amass v5

**amass v5** works differently from the other tools: `amass enum` has a *collection engine* (a daemon on port 4000) collect into amass's own database, and `amass subs` prints the names found. arsenal runs both in order and looks after the engine: it starts one only when none is running, and stops the one it started. An engine that was already running is left alone. amass binds port 4000 on **every interface**.

### crawl: JavaScript analysis

**JS analysis works on a copy.** The crawl stage downloads each script once, at the engagement's rate, into `recon/js/`, and makes four passes over the copies — so a pass can be run again without touching the target. `jsluice urls` reports what looks like a URL — a host, an extension, a parameter. `jsluice-strings` reads the string literals that are paths of two or more segments, which is how a single-page app names its API: on Juice Shop the first pass returned 4 chunk imports from a 1.2 MB bundle, the second 59 API paths (`/api/Users`, `/rest/admin`). `jsluice-methods` pairs a path with the verb a script calls it with (`POST /rest/user/login`, `PUT /rest/continue-code/apply/`), and `jsluice-secrets` looks for secrets in the code — of which arsenal stores only the kind and the file, never the value. xnLinkFinder is disabled in `config/tools.yaml`; the reasons are in the comment there.

### discover: what counts as a hit

Content discovery (ffuf, feroxbuster) stores a hit only when it is an endpoint: a success, redirect, 401 or 403, with a body, and not a traversal payload. 404 and 400 pages and 500s from a broken front page are dropped. The raw tool output keeps everything.

**The directory-listing check** asks the live host for the paths already known to it that could be a directory, and keeps the ones that answer with a listing — what it lists, not what it holds: Juice Shop's `/ftp` showed `package.json.bak`, `encrypt.pyc`, `incident-support.kdbx` and a `quarantine/` folder that no other tool had mentioned. It downloads nothing from a listing; the interesting names are for you to ask for by hand.

**arjun looks for parameters on the front page and then on up to 25 parameterised endpoints already known for that host.** On both real targets the front page alone gave nothing — a 500 on one, and a single-page app's index takes no parameters by construction — while on the SPA's API it found 27, including a hidden `new` on `/rest/user/change-password?current=`.

### scan: what a nuclei result is called

An `info` result is recon, not a vulnerability, and it is kept: a technology — the product a host runs — is stored as `tech`, every other `info` as `info`, one row per missing security header. A finding with a severity from low to critical is `vuln`. Each names the host as the URL it was found on (`@ http://172.24.77.67:3000`).

A profile without a `nuclei` section gets nuclei's automatic mode (`-as`), which is technology-driven: on an application built to be vulnerable it named the product and stopped. `arsenal doctor` counts the templates the profile selects on your machine.

## Reading the output: nothing found, or failed?

A failed tool is never shown as `+0 assets`; its real error line is printed. Since v1.5 the opposite mistake is gone too — a tool that simply found nothing is not reported as a problem:

- `✓ subfinder (31.4s, nothing found)` — the tool ran, wrote nothing, and said nothing wrong.
- `⚠ waymore: no output after 21.2s; stderr → [ ERR ] There was an unexpected response from the API` — an error on its stderr. (A line that calls itself a warning is not one: gau logs a missing `~/.gau.toml` on every run.)
- `nuclei: +11 finding(s) on 1 host(s): 10 info, 1 tech — 65 error(s) on 5553 request(s)` — nuclei counts its own requests. One failed request in ten is a warning (`the scan is incomplete`); and "nothing found" together with failed requests is reported as such, never as `nothing found`. Without that count a target that drops the scanner — or a WAF that tarpits it — looks exactly like a clean scan: nuclei exits 0 and says nothing.
- `[active] FAILED: no name in scope resolves (taarget.com): check the spelling, and that DNS works from here` — the active stage stops there, instead of reporting naabu, dnsx and httpx for writing nothing.

## Integrations

### Burp feed

`arsenal burp` feeds the application's own URLs through Burp so the site map fills before manual work: every live host, every URL in the store that is an endpoint of the application, and the candidate lists — not archive junk, payloads or static files (67 of the 141 stored URLs on Juice Shop were left out). One plain GET per URL, always through the proxy (`no_proxy` does not bypass it), no faster than the engagement's rate. A 4xx from the target counts as fed: Burp has it. `--list` prints the URLs and sends nothing, to review them or to replay them from somewhere Burp is reachable.

**From WSL in the default NAT mode Burp on Windows is not on 127.0.0.1.** Bind Burp's listener to the Windows host's address on the WSL network — the default route's gateway; `arsenal burp` names it when nothing gets through — let it through the Windows firewall, and pass `--proxy http://<that address>:8080`. A listener bound to loopback on Windows cannot be reached from WSL at all.

### Tracker sync

`arsenal sync` sets Recon rows to *In Progress* and adds evidence paths in the tracker. **It never touches Status=Pass/Fail or Severity — those stay yours.** The tracker is rewritten in place; the file as it was before the sync is kept beside it as `<name>.bak.xlsx`.

### AI triage

`arsenal triage` has Claude Code rank targets and suggest tests. **It only runs when `ai.allowed: true` in scope.yaml.** It sends summarised recon (not raw secret values) to the model, so enable it only with client approval.

## Scope

`scope.yaml` is checked before any host, IP or URL is touched. Out-of-scope items are written to `out_of_scope.log` and never scanned. CDN/cloud IPs are scoped by hostname, not range.

A bare IP address is **out of scope unless** it is covered by `in_scope.cidrs`, it is the address the engagement is scoped to (`domain: 172.24.77.67`), or arsenal resolved it itself from an in-scope domain — and an address it resolved stays in scope for the rest of the engagement, across runs. An IP-literal URL harvested from public archives is therefore dropped, never scanned.

Candidate lists also leave out what no tester can work with: real-time transport handshakes (`socket.io/` polling: a new URL per poll), static files, and archive junk.
