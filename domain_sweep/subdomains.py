"""Motor 2: on-demand subdomain enumeration of a known root domain.

Candidates come from CT (crt.sh per domain), brute-force of the wordlist, OTX,
HackerTarget and optionally the `subfinder` binary. Only hosts that resolve are
kept. `source` of a result is the FIRST source that yielded the host, in the
order: crtsh, otx, hackertarget, subfinder, brute.
"""
from __future__ import annotations

import asyncio
import dataclasses
import secrets
import shutil

from domain_sweep.config import Config
from domain_sweep.models import Subdomain
from domain_sweep.ratelimit import HostLimiter
from domain_sweep.sources.crtsh import crtsh_discover
from domain_sweep.sources.enrichment import hackertarget_subdomains, otx_subdomains
from domain_sweep.verify import resolve_dns


_SUBFINDER_TIMEOUT_S = 120
_WILDCARD_PROBES = 2
# CT-per-domain is best-effort enrichment: never let a slow crt.sh dominate enum.
_CT_PG_TIMEOUT_S = 4.0
_CT_TOTAL_TIMEOUT_S = 10.0


def _under(domain: str, host: str) -> str | None:
    h = host.strip().lower().lstrip("*.").rstrip(".")
    return h if h.endswith("." + domain) else None


async def _ct(domain: str, cfg: Config) -> list[str]:
    fast = dataclasses.replace(cfg, crtsh_pg_timeout_s=_CT_PG_TIMEOUT_S, retry_attempts=1)
    try:
        res = await asyncio.wait_for(crtsh_discover("." + domain, fast), _CT_TOTAL_TIMEOUT_S)
    except Exception:  # includes TimeoutError: enrichment only, never fatal
        return []
    return [c.host for c in res.candidates]


async def _subfinder(domain: str) -> list[str]:
    exe = shutil.which("subfinder")
    if not exe:
        return []
    try:
        proc = await asyncio.create_subprocess_exec(
            exe, "-d", domain, "-silent",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=_SUBFINDER_TIMEOUT_S)
        except asyncio.TimeoutError:
            proc.kill()
            return []
        return out.decode(errors="replace").split()
    except Exception:
        return []


def _brute(domain: str, cfg: Config) -> list[str]:
    try:
        lines = cfg.subdomain_wordlist.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [f"{p}.{domain}" for p in (ln.strip() for ln in lines) if p and not p.startswith("#")]


async def enumerate_subdomains(
    domain: str, cfg: Config, *, use_subfinder: bool = False
) -> list[Subdomain]:
    domain = domain.strip().lower().rstrip(".")
    tasks = [_ct(domain, cfg), otx_subdomains(domain, cfg), hackertarget_subdomains(domain, cfg)]
    names = ["crtsh", "otx", "hackertarget"]
    if use_subfinder and shutil.which("subfinder"):
        tasks.append(_subfinder(domain))
        names.append("subfinder")
    # All sources run concurrently; a failing one yields [] and never aborts the rest.
    results = await asyncio.gather(*tasks, return_exceptions=True)
    groups = [(n, [] if isinstance(r, BaseException) else r) for n, r in zip(names, results)]
    groups.append(("brute", _brute(domain, cfg)))

    first: dict[str, str] = {}
    for source, hosts in groups:
        for h in hosts:
            h = _under(domain, h)
            if h:
                first.setdefault(h, source)

    limiter = HostLimiter(cfg.per_host_rate, cfg.per_host_concurrency)

    # Wildcard guard: random labels that resolve reveal a `*` record.
    probes = await asyncio.gather(
        *(
            limiter.run("dns", lambda h=f"{secrets.token_hex(8)}.{domain}": resolve_dns(h))
            for _ in range(_WILDCARD_PROBES)
        )
    )
    wildcard_ips: set[str] = set()
    for info in probes:
        if info.resolves:
            wildcard_ips.update(info.a)
            wildcard_ips.update(info.aaaa)

    async def one(host: str) -> Subdomain | None:
        info = await limiter.run("dns", lambda: resolve_dns(host))
        if not info.resolves:
            return None
        ips = list(info.a) + list(info.aaaa)
        # Brute-only hosts matching the wildcard set are artifacts; evidence sources are kept.
        if first[host] == "brute" and wildcard_ips and set(ips) <= wildcard_ips:
            return None
        return Subdomain(host=host, ips=ips, source=first[host])

    results = await asyncio.gather(*(one(h) for h in first))
    return [r for r in results if r]
