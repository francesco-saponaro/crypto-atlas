# Crypto Atlas

A cryptographic inventory. Two scanners look at a list of servers and record the cryptography each one uses. An API
joins their reports into one inventory of servers and certificates. A set of rules then points out what is weak,
worst first, and says how ready each application is for post-quantum cryptography.

It answers one question for a security engineer: **where is our weak cryptography, and what do we fix first?**

## Run the demo

You need Node 24 and pnpm 10. Then, from a fresh clone:

```
pnpm demo
```

That one command:

1. installs the packages
2. loads the scans saved in `runs/`
3. starts the API
4. starts the web app
5. waits until both answer, then prints the link: **http://127.0.0.1:5173**

Ctrl+C stops everything. The demo never scans anyone: it only shows scans that are already saved, so it works offline
and gives the same result every time.

What you'll see:

| Page | The question it answers |
| --- | --- |
| **Servers** | Which servers are OK? Worst first, with the TLS versions each accepts, whether it is quantum-safe, and which scanner saw what |
| **One server** | What's wrong, why it matters, and what to do. Where the two scanners disagree, it says so in a sentence |
| **Certificates** | Which certificates are expired, expiring or weak, and how many servers use each one |
| **Problems** | Each kind of problem once, with every server it affects: fix one certificate, fix every server that uses it |
| **Applications** | Is each group of servers ready? A score out of 100, and the reason in words |

## Run a real scan

The scanners only ever touch the hosts in [`scope.json`](scope.json): public test servers run for exactly this kind of
testing (badssl.com, and Cloudflare's post-quantum test page). Anything not on that list is refused before a single
packet is sent.

```
pnpm scan:all
```

This runs both scanners, one server at a time:

- `pnpm scan` runs the **TLS probe** (written in this project) and saves one CBOM file in `runs/`.
- `pnpm nmap` runs **Nmap** and saves its XML reports in `runs/<date>-nmap/`. It needs [Nmap](https://nmap.org)
  installed.

Then `pnpm demo` loads the new scans next to the old ones. For each server, only the latest scan from each scanner counts.

## How it works

```
 scope.json ──► TLS probe ──► CBOM ─┐
            └─► Nmap ──► XML ──► CBOM ─┴─► API (checks, then saves) ──► database
                                                                         │
                  web app ◄── servers, problems, readiness ◄── correlation + rules
```

| Folder | What's in it |
| --- | --- |
| `packages/cbom` | The CycloneDX 1.6 CBOM format, as zod schemas: the one shape every scanner writes |
| `packages/sensors` | The TLS probe, the Nmap runner and parser, the allow-list check, the rate limiter |
| `apps/api` | The API: upload, correlation, the rules, readiness, the database and its migrations |
| `apps/web` | The web app (React + Vite) |
| `runs/` | The real scans, saved, so the demo can show them without scanning again |

## Decisions, and why

**A shared format: CBOM (CycloneDX 1.6).** Both scanners turn what they found into the same standard format before the
API sees it. The API doesn't care which tool produced a report, and a third scanner only needs to write CBOM. Fields
come from the specification; nothing is invented.

**Two scanners, and both reports are kept.** A server is identified by `host:port` and a certificate by its SHA-256
fingerprint, so when both scanners report the same thing it is stored once, with both reports as evidence. When they
disagree, nothing is thrown away: the server is judged by the weakest thing either one saw. A scanner can miss a TLS
version, but it can't make one up, and an attacker only needs the weakest option to work.

**Correlation is worked out when asked, not stored.** The database keeps exactly what each scanner reported. The joined
view is computed from it on every request, so a rule change or a new scan never leaves stale results behind.

**A real Postgres with no server to install: PGlite.** Real constraints (unique keys, foreign keys, checks) and real
migrations, written with Drizzle, in a database that runs inside Node. Anyone can clone and run it.

**Every upload is checked, in a fixed order.** Size limit (5 MB) → valid JSON → the CBOM schema (zod) → consistency →
one database transaction. A broken upload is refused with a clear reason and saves nothing. Uploading the same scan
twice is recognised by its serial number and skipped.

**An audit log that can't be rewritten.** Every upload and every new application is logged, refused ones too. A
database trigger blocks any change or deletion of past entries.

**Plain rules, kept apart from everything else.** Each rule is a small function: TLS 1.0/1.1, SHA-1/MD5 signatures,
RSA under 3072 bits, no post-quantum key exchange, certificates expired or expiring. Each takes the date as an input, so
tests never depend on today's date.

**A readiness score anyone can check by hand.** Each server starts at 100 and loses 25 for each problem to fix now and
10 for each one to plan for. An application is only as ready as its weakest server. The app shows the sum, for example
"100 − (2 × 25) − (3 × 10) = 20".

**Plain words in the app.** Each page answers one question. Severities are "Fix now" and "Plan to fix", and every
problem says why it matters and what to do.

**Local only, on purpose.** The API and the web app listen on 127.0.0.1 only, since there is no login yet. The web app
reaches the API through its own address (a proxy), so the API never opens itself to other sites.

## Guardrails

- **The allow-list.** Both scanners check `scope.json` before connecting. Nmap's arguments are passed as a list with
  no shell, so a host name can't smuggle in a command. Scans run one server at a time with a gap between connections.
- **The tests come first.** Every change starts with a failing test. `pnpm check` (lint, typecheck, tests) must pass.
- **The pre-commit hook** runs `pnpm secrets` and `pnpm check`, so a commit with a failing test or a leaked key is stopped.
- **CI on every pull request** runs the same checks, and `main` is protected: nothing is merged without a green run.
- **[`AGENTS.md`](AGENTS.md)** sets the rules for coding agents working in this repo: never weaken a test, never switch
  off a check, never touch the allow-list, ask before adding a package.

## Limits

What Crypto Atlas doesn't do yet, or doesn't do well:

- **Only TLS servers.** It doesn't look at certificates and keys on disk, at source code, or at cloud services. A file
  scanner and Semgrep are the next sensors.
- **Nmap sometimes comes back empty or partial.** Its TLS check opens hundreds of connections, and on a busy public
  server some fail. In the saved scan it returned nothing for two servers and missed versions on another. The app says
  so, and uses the TLS probe's results there, but it can't know what neither scanner saw.
- **The TLS probe sees the key exchange the server picks,** not every one it supports. A server could accept a
  post-quantum key exchange and still pick a classic one.
- **Only the TLS probe reports certificates.** Nmap's TLS check doesn't say which certificate it was shown.
- **Cipher suites are recorded but not compared** between the two scanners, and no rule judges them yet.
- **Post-quantum readiness looks at the key exchange only.** It doesn't yet look at post-quantum certificates, which
  aren't in use on the public web.
- **Nmap's list of known vulnerabilities (`vulners`) is collected but not used.** Matching it against the list of
  exploited vulnerabilities (KEV) is a planned rule.
- **The score is a simple, explainable rule of thumb,** not an industry standard.
- **One user, one computer.** No login, no organisations, no CBOM export yet.
- **The scans are snapshots.** Test servers change: a certificate that is valid today will show as expired after its
  end date.

## Commands

| Command | What it does |
| --- | --- |
| `pnpm demo` | Install, load the saved scans, start the API and the web app |
| `pnpm scan:all` | Scan every server in `scope.json` with both scanners |
| `pnpm scan` / `pnpm nmap` | One scanner only |
| `pnpm seed` | Load everything in `runs/` into the database (stop the API first: only one program may open the database at a time) |
| `pnpm api` / `pnpm web` | Start the API (port 3000) or the web app (port 5173) on their own |
| `pnpm check` | Lint, typecheck and every test |
| `pnpm secrets` | Look for keys, tokens and passwords in every file |

The full plan is in [`SPEC.md`](SPEC.md).
