# arsenal — roadmap

_As of 10 Dec 2026 · v1.4.0_

Where the project is going, and why. What works today and what is not verified is
in [STATUS.md](STATUS.md); how to install and use it is in [README.md](README.md).

## Where it is

v1.4.0. The five stages have run end to end on two different kinds of real target —
a classic multi-page site (testasp.vulnweb.com) and a single-page app on an IP
address and port (OWASP Juice Shop) — and 124 tests hold the behaviour those runs
exposed.

| Stage | What it does today | What is missing |
| --- | --- | --- |
| passive | Subdomains from public sources and ASN ranges, archived URLs, secrets in a GitHub org | Nothing for a private address. No search-engine or GitHub code dorking, no Shodan or Censys. The passive sources need API keys for real volume. |
| active | Name permutation and resolution, port scan, service detection, web probe — for a name, or for an address with named ports | The top 1,000 ports unless `ports:` names others |
| crawl | Headless browser crawl; endpoints and parameters from JavaScript, including the bare API paths of a single-page app | No HTTP methods. An endpoint whose path holds an expression in the middle is dropped. |
| discover | Content discovery, parameter discovery on the endpoints already known, WAF detection, TLS audit | feroxbuster has not completed a run at its current depth. The TLS parser has never seen real output. |
| scan | nuclei in automatic mode, dalfox on every parameterised endpoint | **nuclei's automatic mode found nothing on an application built to be vulnerable**: it names the product and stops. No SQL-injection, SSRF or access-control testing — those stay manual, by design. |
| after | Candidate lists by bug class, a report, Excel tracker sync, a Burp feed | `arsenal burp` has never talked to a real Burp |

## What does not change

- **Scope first.** Every host, IP and URL is checked against the engagement's
  `scope.yaml` before a tool touches it, and exclusions win. A tool result that
  arsenal cannot scope is not used.
- **It never auto-exploits.** It does recon through light scanning and hands over a
  prioritised to-do list. Exploitation stays with the tester.
- **Validated on real output.** A command template or a parser counts as working
  only after it has run against the installed tool version on a real target. Most of
  the bugs in STATUS.md came from templates written for documented or older tool
  versions and never run; that is why the README pins them.
- **A target that answers nothing is reported, not glossed over.** A stage that ends
  with nothing usable is marked `failed`, and `arsenal run` exits with code 1.
- **AI stays human-in-the-loop.** The model analyses and proposes; a person runs it.
  `ai.allowed` in `scope.yaml` is the gate.

## What comes next

### v1.5 — close the gaps the runs exposed
- **`arsenal doctor` checks tool versions** against the ones each template and
  parser was validated with (a `validated_with` version per tool in `tools.yaml`).
- **nuclei template sets per profile**: automatic for `quick`; exposures, misconfig,
  default-login and takeover tags for `standard`; the full set for `deep`. Run it on
  the known endpoints as well as on the hosts. Decide how `info` findings are shown:
  the product name is recon, not a vulnerability, and today it is thrown away.
- **Re-run a single tool** without re-running its stage
  (`arsenal run <name> --tool <t>`). The Juice Shop discover stage had to be
  finished by hand after the target restarted.
- **Feed `arsenal burp` clean URLs** (candidates and the filtered store), not
  everything.
- **API endpoints with their methods**: `jsluice urls` reports methods; the strings
  pass could pair a path with the `get` or `post` call that carries it.
- **A gentler default for targets that matter.** A lab application restarted under
  content discovery at 100 req/s with 40 parallel connections; the cause was never
  found.
- **Parallel passive stage**; time caps for amass and waymore in `quick`.
- dnsreaper (subdomain takeover), `jsluice secrets` mode, theHarvester.

### v1.6 — external intelligence (a new `surface` stage)
- Shodan, Censys or Netlas by domain and CIDR; keys in
  `~/.config/arsenal/keys.yaml`, outside the repo.
- GitHub code-search dorking across all of GitHub, not only the org (needs a PAT).
- subfinder API keys; search-engine dork *lists* for manual review (no scraping).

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

- Only the `quick` profile has ever run on a target.
- nuclei in automatic mode (see the table above).
- feroxbuster at its current depth; the tlsx parser; trufflehog, graphw00f and
  wpscan on real data.
- `arsenal burp` against a real Burp listener; `arsenal triage` with
  `ai.allowed: true`.
- A target that is not a lab restarted under content discovery once.

## Picking something up

- **To add a tool:** an entry in `config/tools.yaml`, a parser in
  `arsenal/parsers.py` if its output format is new, and a test built from a real
  line of its output.
- **To say it works:** run the stage against a target you are allowed to test, with
  the tool version you installed. Then run the tests:
  `python3 -m unittest discover -s tests -p 'test_*.py'`.
- **To change behaviour:** keep the scope guard absolute, keep secrets out of the
  store and the report, and keep the engagement's `rate_limit` a hard ceiling for
  every tool that sends traffic.
- **To record what you found:** STATUS.md is the source of truth for what works and
  what was fixed; this file for what comes next.
