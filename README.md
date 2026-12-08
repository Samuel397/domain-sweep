# domain-sweep

Keyword-driven domain discovery + subdomain enumeration, using only free data sources.

Given a keyword, `domain-sweep` finds registered root domains that contain it (Certificate Transparency via crt.sh, plus `dnstwist` permutations/typosquats), verifies each (RDAP → WHOIS fallback, DNS), deduplicates to the registrable domain (eTLD+1), and stores the result in SQLite. On explicit request it enumerates subdomains of a given domain (CT + DNS brute-force with wildcard filtering + AlienVault OTX / HackerTarget + optional `subfinder`).

Async engine (`asyncio`), conservative rate-limiting, no paid APIs, no mandatory external binaries.

## Install

```bash
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

Python 3.11+.

## Usage

Passive discovery (never touches subdomains):

```bash
domain-sweep discover acme --out json --out-path acme.json
```

Options: `--scope TEXT` (advisory, logged), `--db PATH`, `--sources crtsh,dnstwist`, `--out csv|json`, `--out-path PATH`.

Active subdomain enumeration for one explicit domain (runs only when you ask):

```bash
domain-sweep enum acme.com --subfinder
```

Options: `--db PATH`, `--run-id N`, `--subfinder`, `--wordlist PATH`.

## A note on completeness

crt.sh's public Postgres does not reliably complete a substring (`%keyword%`) search — it times out on common keywords — so the tool falls back to the crt.sh HTTP endpoint and is **honest about incompleteness**: whenever a result cannot be guaranteed complete it is flagged `TRUNCATED/INCOMPLETE` rather than presented as the full picture. An empty result is only trusted when the authoritative query actually completed. True exhaustive keyword search (chunked queries) is future work.

## Responsible use

This is reconnaissance tooling. Use it only against domains and organizations you are authorized to assess.

## Tests

```bash
pytest            # unit suite (offline)
pytest -m integration   # live checks against crt.sh (network, slow)
```
