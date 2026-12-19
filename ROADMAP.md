# arsenal — roadmap

_As of 19 Dec 2026 · v1.5.1, and what has changed since (not released)_

Where the project is going, and why. What works today and what is not verified is
in [STATUS.md](STATUS.md); how to install and use it is in [README.md](README.md).

## Where it is

v1.5.1. The five original stages have run end to end on two different kinds of real target —
a classic multi-page site (testasp.vulnweb.com) and a single-page app on an IP
address and port (OWASP Juice Shop) — and 297 tests hold the behaviour those runs
exposed.

On 13 Dec the other three profiles, `standard`, `deep` and `stealth`, ran for the first
time, on five hosts of a production domain behind a CDN. Each ran from end to end, and
together they showed what a lab cannot: a hole in the scope guard, a secret standing in a
report, a tool refused by the CDN and reported as having found nothing. The
scope-and-safety half is fixed in v1.5.1 (STATUS.md section 4.5), which has run through
every stage on a lab built for it, and — its crawl and scan — on Juice Shop (STATUS.md
section 5.6). **What a tool reports** is fixed since, in the working tree and not
released (STATUS.md section 4.6): a fuzzer refused by a CDN is named and not run, a name
on a CDN is not port-scanned, an archive source that finds nothing says which of its
sources did not answer, and a tool's legend is not an error. 319 tests hold it, and
nothing else has: it has not run against a real target. Time and volume, and noise, are
open in STATUS.md section 7.1, and they come before anything below.

Since 19 Dec the working tree also has a `surface` stage (Shodan, Censys, Google
dorks, GitHub code search) and no longer has `wpscan` or `graphw00f`. The surface
stage sends no traffic to the target and is held by tests against local API doubles.
On 19 Dec it ran with real Shodan and GitHub keys over four scoped subdomains
(STATUS.md 5.7); Censys, which needs an organization_id, was skipped and Google
dorks were not executed. 369 tests hold the working tree.

The working tree also has the scheduler foundation: a dependency-aware task
scheduler, a task/event ledger in the store, and parallel content discovery (one task
per live host, `workers` in the profile or `--workers`, with the rate ceiling divided
among workers). Parallel discover has since run on two Honda and four Tesla live hosts
with two workers, bounded to ports 80/443 and a nine-word list (STATUS.md 5.8). The
pipeline is still fixed; the capability registry and approval queue are built, but the
agentic planner is not.

v1.5 closed the gaps those runs had left. It is the first version that reads what a
tool says about a target instead of only what it found: the version it is, how many
of its requests failed, and the difference between *nothing found*, *could not
ask*, and *the target stopped answering*.

| Stage | What it does today | What is missing |
| --- | --- | --- |
| passive | Names and addresses from public sources (subfinder, theHarvester, amass, side by side), ASN ranges, subdomain takeovers (dnsReaper), archived URLs, secrets in a GitHub org | Nothing for a private address. The passive sources need API keys for real volume. dnsReaper has only run on names with nothing to take over. |
| surface | Shodan and Censys by domain, CIDR and target address; Google dork queries (and their in-scope results with a search key); GitHub code search. No target traffic; responses cached under `recon/surface/cache/`; external data is a lead, not a scope grant | Not run against a real provider yet: field shapes come from provider documentation and tests against local API doubles. No Netlas. Shodan/Censys read one page per query and stop on 401/403/429. |
| active | Name permutation and resolution, port scan, service detection, web probe — for a name, or for an address with named ports. Stops with the reason when no name resolves. A redirect is recorded and followed inside the scope, and where it leads becomes a live host of its own. A name on a CDN is not port-scanned, and nmap is not run on the CDN's address (since 14 Dec, unreleased) | The top 1,000 ports unless `ports:` names others. A name on a CDN is known by its CNAME chain: an apex name has none, and is recognised only when it shares an address with one that has |
| crawl | Headless browser crawl, kept to the hosts it is given, then four passes over a copy of every script: URLs, bare API paths, the method a script calls a path with, secrets | It does not finish on a single-page app: it starts from every endpoint the store knows (69 on Juice Shop), each a page load in a headless browser, and ran to its 1,800 s ceiling. The headless browser loads whatever a page references, on any host, and follows a page's redirects — as a visitor's browser does; left as it is. No request bodies, headers or authentication. An endpoint whose path holds an expression in the middle is dropped. |
| discover | Content discovery, parameter discovery on the endpoints already known, a directory-listing check, WAF detection, TLS audit. A fuzzer refused on the front page is named and not run (since 14 Dec, unreleased) | feroxbuster has completed runs at depth 2 and 4, never one that recursed. The refusal check is one request: a refusal that comes only after a hundred is not seen |
| scan | nuclei with a template set per profile — 13 findings on Juice Shop, where automatic mode found none — and dalfox on every parameterised endpoint. Failed requests are counted and reported. A template that would ask another host is not run; a finding outside the scope is dropped; what a finding extracts is stored by name | No SQL-injection, SSRF or access-control testing: those stay manual, by design. The `standard` and `deep` template sets have each run once (13 Dec). A template that assembles another host at run time is not seen |
| after | Candidate lists by bug class, a report, Excel tracker sync, a Burp feed of the application's own URLs — verified against a real Burp | `arsenal burp` cannot reach a Burp that listens on Windows' loopback, as seen from WSL: the listener has to be bound to more than loopback |

## What does not change

- **Scope first.** Every host, IP and URL is checked against the engagement's
  `scope.yaml` before a tool touches it, and again whenever a later stage builds a
  list from what is stored; exclusions win. A tool result that arsenal cannot scope
  is not used, and what a tool does on its own is held as far as its own files
  allow: a nuclei template that asks another host is not run, the crawler stays on
  the hosts it is given, and a redirect is followed only inside the scope. Two holes
  in that were found on 13 Dec and are closed in v1.5.1 (STATUS.md 4.5). What the
  headless browser loads is not held (STATUS.md 7).
- **It never auto-exploits.** It does recon through light scanning and hands over a
  prioritised to-do list. Exploitation stays with the tester.
- **Validated on real output.** A command template or a parser counts as working
  only after it has run against the installed tool version on a real target. Most of
  the bugs in STATUS.md came from templates written for documented or older tool
  versions and never run; that is why the README pins them, and why
  `arsenal doctor` now compares what is installed with what was validated.
- **Third-party data is a lead, not a scope grant.** Shodan, Censys, dorks and GitHub
  code search never send traffic to the target. Their hostnames pass the scope check,
  and an address is stored or scanned only when the scope already covers it (a listed
  CIDR, the target address, or an address arsenal resolved itself).
- **A "nothing" says why.** A tool that found nothing, a tool whose requests
  failed, a target that stopped answering, and a fuzzer that a CDN refuses are
  different reports, and arsenal keeps them apart. A stage that ends with nothing
  usable is marked `failed`, and `arsenal run` exits with code 1.
- **AI stays human-in-the-loop.** The model analyses and proposes; a person runs it.
  `ai.allowed` in `scope.yaml` is the gate.

## What came out of v1.5

The list is in STATUS.md section 4.4. What it adds up to: three habits for whatever
is added next.

- **Ask the tool what it did, not only what it found.** nuclei `-stats` turned
  "no findings" on a target that never answered into a count of failed requests.
- **An empty result is a sentence, not a warning.** dnsReaper finding nothing to
  take over had ended a run as "1 tool problem".
- **A misspelt domain is one line, not three tool failures.** The active stage stops
  with the reason.

## What comes next

### v1.6 — the agentic scheduler (foundation built)
- `arsenal/scheduler.py` runs tasks with dependencies, one lane per host, a task
  that fails cancelling the others, and a task/event ledger in `assets.db`.
  `discover` now runs one task per live host; `--workers` and the profile's
  `workers` bound it, and each worker gets an equal share of `rate_limit`.
- Still to do: the full task DAG and streaming triggers, and the LLM planner/worker
  layer. The scheduler itself does not call a model.

### v1.6 — capability registry and approval queue (built)
- `arsenal/capabilities.py` registers the pipeline tools with a risk tier and adds
  approval-gated capabilities outside the automatic pipeline.
- `arsenal request`, `arsenal approvals`, `arsenal approve` and `arsenal reject`
  form the human-approved path: the request records a target and command, approval
  rechecks scope, runs one capability and keeps its command and output under
  `evidence/<task-id>/`. `validate.sqli` (SQLMap detection only) is the first one.
- Still to do: run `validate.sqli` against a lab or an authorised target; add more
  validation capabilities (commix, jwt_tool) and per-action budgets.

### v1.6 — the `surface` stage (built; first real run on Shodan and GitHub)
- Shodan, Censys, Google dorks and GitHub code search are in the working tree as
  `surface`; keys are in `~/.config/arsenal/keys.yaml` (or `ARSENAL_KEYS`), outside
  the repo. The dork query list is written either way; with a Google key the queries
  run and only in-scope result URLs are stored.
- Still to do: Censys with an organization_id; Google dorks with a search key; Netlas;
  subfinder API keys; more search-engine dork lists for manual review (no scraping).

### v1.6 — finish what v1.5 started
- **Count requests and failures for every tool that sends traffic.** nuclei's are
  read now; ffuf, feroxbuster, httpx and katana each print progress of their own,
  and none of it is read.
- **A Burp listener WSL can reach.** `arsenal doctor` could say whether the Windows
  host's address and port answer from here, so it is known before a feed, not after.
- **v1.5.1's passive, active and discover stages on a real site.** Its crawl and
  scan ran on Juice Shop (STATUS.md 5.6); the rest is held by tests and by one run of
  every stage on a lab (STATUS.md 5.5). The first run of the rest is to be looked at,
  the redirect following first — and it is also the first real-target run of what has
  changed since (STATUS.md 4.6), which has tests and nothing else behind it: the
  fuzzers' one request for the front page comes second.
- **Fewer starting addresses for the crawl.** On Juice Shop the crawler started from
  69 addresses — every endpoint the store knows — each a page load in a headless
  browser of a single-page app, and ran to its 1,800 s ceiling while kept to its one
  host (STATUS.md 5.6). Its options are not the cause: the starting addresses are.
  The pages, with a cap per host, instead of every endpoint.
- **The headless crawl stays as it is** (decided 14 Dec). arsenal gives the browser
  the live hosts only, but the browser then loads what a page references, on any
  host, and follows a page's redirects; katana has no option against it in headless
  mode (STATUS.md 7). A filtering proxy in front of the browser would hold it — and
  would also stop the third-party scripts and embeds an in-scope page carries, which
  changes what the crawl sees. That was weighed, and the crawl left alone. On a
  programme that counts a plain GET to an out-of-scope host, the JavaScript passes
  can be run on their own with `--tool`.
- **What the 13 Dec runs found open** (STATUS.md 7.1): what a tool reports is fixed
  since, unreleased (STATUS.md 4.6). Time and volume — the crawl's starting
  addresses first — and noise are open.
- tlsx's pin, now that its parser has read real TLS output (13 Dec); dnsReaper on a name
  with something to take over.

### v1.7 — bug-bounty operating model
- `arsenal watch`: scheduled re-runs, a diff against the store (`first_seen` is
  already recorded), notifications on new names, ports, parameters and endpoints.
- VHost and Host-header fuzzing for CDN-fronted targets.

### v2.0 — AI layer (human-in-the-loop)
- AI as analyst: rank candidates, review JavaScript for auth flows and hidden
  parameters, map candidates to the tracker's test cases, separate nuclei signal
  from noise.
- AI as planner: per candidate, ready-to-run and in-scope command lines. **The human
  pulls the trigger.**
- `ai.allowed` remains the gate for client work; check each programme's own AI
  policy.
- ARTEX (AGPL) stays a lab experiment.

## Not verified yet

Read this before trusting a "0 findings" or an empty list. STATUS.md section 7 has
the detail.

- Each profile has run once. `quick` on two lab targets; `standard`, `deep` and `stealth`
  once each, on five hosts of one CDN-fronted domain (13 Dec). `deep` ran on one host: no
  parameterised endpoint for dalfox, nothing found for its fuzzers to recurse into.
  Nothing is known about how they behave on a target with a login, an API or parameters.
- v1.5.1's passive, active and discover stages on a real site: its crawl and scan
  ran on Juice Shop (STATUS.md 5.6); the rest is held by tests and by one run of every
  stage on a lab built for it (STATUS.md 5.5).
- What has changed since v1.5.1 (STATUS.md 4.6) on a real target: tests, the real
  ffuf, feroxbuster and gau against throwaway targets, and a dry run on a copy of an
  engagement hold it so far. A name on a CDN is known by its CNAME chain, so an apex
  name is seen only through a shared address.
- The headless crawl in what the browser loads: it is not held to the scope there
  (STATUS.md 7), and it stays as it is. It does not finish on a single-page app.
- The `surface` stage has had one real run, on Shodan and GitHub only; its Censys
  Platform path was skipped for lack of an organization_id, and the Google dorks have
  not been executed. Their response shapes have not been seen live.
- Parallel `discover` has run on two Honda and four Tesla live hosts with two workers
  and the expected 15/s lease each (STATUS.md 5.8), but only with ports 80/443 and a
  nine-word list; a full fuzz and a mid-run target-down on multiple hosts are still
  unverified.
- `validate.sqli` has only been tested with a mocked Runner: SQLMap itself has not
  run through the approval queue, so its command and output shapes are unverified.
- What the 13 Dec runs found open (STATUS.md 7.1): the time and volume of an archive,
  the crawl's starting addresses, nmap once per address, and the rest.
- feroxbuster with recursion; trufflehog on real data.
- `arsenal burp` from WSL to a real Burp. The feed code itself was run against a
  real Burp on the Windows side (80 of 80 fed, 0 failed); the hop from WSL needs
  Burp's listener bound to more than loopback.
- `arsenal triage` with `ai.allowed: true`.
- A target that is not a lab restarted under content discovery once (5 Dec). The
  fuzzers now stop when the target stops answering; nothing else changed.

## Picking something up

- **To add a tool:** an entry in `config/tools.yaml`, a parser in
  `arsenal/parsers.py` if its output format is new, a `validated_with` version once
  it has run on a real target, and a test built from a real line of its output.
- **To say it works:** run the stage against a target you are allowed to test, with
  the tool version you installed. Then run the tests:
  `python3 -m unittest discover -s tests -p 'test_*.py'`.
- **To change behaviour:** keep the scope guard absolute, keep secrets out of the
  store and the report, and keep the engagement's `rate_limit` a hard ceiling for
  every tool that sends traffic.
- **To record what you found:** STATUS.md is the source of truth for what works and
  what was fixed; this file for what comes next.
