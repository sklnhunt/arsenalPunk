# arsenal — roadmap

_As of 13 Dec 2026 · v1.5.1_

Where the project is going, and why. What works today and what is not verified is
in [STATUS.md](STATUS.md); how to install and use it is in [README.md](README.md).

## Where it is

v1.5.1. The five stages have run end to end on two different kinds of real target —
a classic multi-page site (testasp.vulnweb.com) and a single-page app on an IP
address and port (OWASP Juice Shop) — and 297 tests hold the behaviour those runs
exposed.

On 13 Dec the other three profiles, `standard`, `deep` and `stealth`, ran for the first
time, on five hosts of a production domain behind a CDN. Each ran from end to end, and
together they showed what a lab cannot: a hole in the scope guard, a secret standing in a
report, a tool refused by the CDN and reported as having found nothing. The
scope-and-safety half is fixed in v1.5.1 (STATUS.md section 4.5), which has run through
every stage on a lab built for it, and not yet on a real site. The rest is open, in
STATUS.md section 7.1, and it comes before anything below.

v1.5 closed the gaps those runs had left. It is the first version that reads what a
tool says about a target instead of only what it found: the version it is, how many
of its requests failed, and the difference between *nothing found*, *could not
ask*, and *the target stopped answering*.

| Stage | What it does today | What is missing |
| --- | --- | --- |
| passive | Names and addresses from public sources (subfinder, theHarvester, amass, side by side), ASN ranges, subdomain takeovers (dnsReaper), archived URLs, secrets in a GitHub org | Nothing for a private address. No search-engine or GitHub code dorking, no Shodan or Censys. The passive sources need API keys for real volume. dnsReaper has only run on names with nothing to take over. |
| active | Name permutation and resolution, port scan, service detection, web probe — for a name, or for an address with named ports. Stops with the reason when no name in scope resolves. A redirect is recorded and followed inside the scope, and where it leads becomes a live host of its own | The top 1,000 ports unless `ports:` names others. A name on a CDN is port-scanned although the address is the CDN's (13 Dec) |
| crawl | Headless browser crawl, kept to the hosts it is given, then four passes over a copy of every script: URLs, bare API paths, the method a script calls a path with, secrets | The headless browser loads whatever a page references, on any host, and follows a page's redirects — as a visitor's browser does. No request bodies, headers or authentication. An endpoint whose path holds an expression in the middle is dropped. |
| discover | Content discovery, parameter discovery on the endpoints already known, a directory-listing check, WAF detection, TLS audit | feroxbuster has completed runs at depth 2 and 4, never one that recursed. A CDN can refuse a tool and arsenal reports "0 paths found" (13 Dec) |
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
- **A "nothing" says why.** A tool that found nothing, a tool whose requests
  failed, and a target that stopped answering are three different reports, and
  arsenal keeps them apart. A stage that ends with nothing usable is marked
  `failed`, and `arsenal run` exits with code 1.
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

### v1.6 — external intelligence (a new `surface` stage)
- Shodan, Censys or Netlas by domain and CIDR; keys in
  `~/.config/arsenal/keys.yaml`, outside the repo.
- GitHub code-search dorking across all of GitHub, not only the org (needs a PAT).
- subfinder API keys; search-engine dork *lists* for manual review (no scraping).

### v1.6 — finish what v1.5 started
- **Count requests and failures for every tool that sends traffic.** nuclei's are
  read now; ffuf, feroxbuster, httpx and katana each print progress of their own,
  and none of it is read.
- **A Burp listener WSL can reach.** `arsenal doctor` could say whether the Windows
  host's address and port answer from here, so it is known before a feed, not after.
- **v1.5.1 on a real site.** The scope-and-safety changes (STATUS.md 4.5) have run
  through every stage on a lab built for them (STATUS.md 5.5). The first run on a
  real site is to be looked at, the redirect following first.
- **The headless crawl held inside the scope.** arsenal gives the browser the live
  hosts only, but the browser then loads what a page references, on any host, and
  follows a page's redirects; katana has no option against it in headless mode
  (STATUS.md 7). A filtering proxy in front of the browser would hold it — and would
  also stop the third-party scripts and embeds an in-scope page carries, which
  changes what the crawl sees. Whether that is wanted is the decision to make first.
- **What the 13 Dec runs found open** (STATUS.md 7.1): a tool refused by a CDN and
  reported as having found nothing comes first among it.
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
- v1.5.1 (STATUS.md 4.5) on a real site: tests, and one run of every stage on a lab
  built for it (STATUS.md 5.5), hold it so far.
- The headless crawl in what the browser loads: it is not held to the scope there
  (STATUS.md 7).
- What the 13 Dec runs found open (STATUS.md 7.1): a tool refused by a CDN and
  reported as having found nothing, naabu behind a CDN, the time and volume of an
  archive, and the rest.
- feroxbuster with recursion; trufflehog, graphw00f and wpscan on real data.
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
