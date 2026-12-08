"""Motor 1 pipeline: discover -> dedupe to registrable roots -> verify -> aggregate."""
from __future__ import annotations

import asyncio

from domain_sweep.config import Config
from domain_sweep.models import (
    Candidate,
    DiscoveryResult,
    DnsInfo,
    RegistrationInfo,
    RootDomain,
    SourceHit,
    SourceResult,
)
from domain_sweep.normalize import dedupe_roots
from domain_sweep.ratelimit import HostLimiter
from domain_sweep.sources.base import DiscoverySource
from domain_sweep.verify import check_registration, resolve_dns

# All verification shares ONE limiter key, so the semaphore and token bucket
# throttle global verify concurrency/rate to cfg.per_host_concurrency/per_host_rate.
VERIFY_KEY = "verify"


async def _run_source(src: DiscoverySource, keyword: str) -> SourceResult:
    """Run one source; a raised exception becomes an error SourceHit."""
    try:
        return await src.discover(keyword)
    except Exception as exc:  # isolate: one source never crashes the run
        return SourceResult(
            candidates=[], hit=SourceHit(source=src.name, count=0, error=str(exc))
        )


async def discover_domains(
    keyword: str, sources: list[DiscoverySource], cfg: Config
) -> DiscoveryResult:
    results = await asyncio.gather(*(_run_source(s, keyword) for s in sources))

    candidates: list[Candidate] = []
    hits: list[SourceHit] = []
    for r in results:
        candidates.extend(r.candidates)
        hits.append(r.hit)  # preserves truncated/error flags

    roots_map = dedupe_roots(candidates)

    limiter = HostLimiter(cfg.per_host_rate, cfg.per_host_concurrency)

    async def verify(root: str) -> RootDomain:
        async def work() -> RootDomain:
            registration = await check_registration(root)
            dns = await resolve_dns(root)
            return RootDomain(
                domain=root, sources=roots_map[root], registration=registration, dns=dns
            )

        try:
            return await limiter.run(VERIFY_KEY, work)
        except Exception:  # isolate: one root never discards the whole run
            return RootDomain(
                domain=root,
                sources=roots_map[root],
                registration=RegistrationInfo(None, "none"),
                dns=DnsInfo(resolves=False, a=[], aaaa=[], ns=[], mx=[]),
            )

    roots = await asyncio.gather(*(verify(r) for r in roots_map))
    return DiscoveryResult(keyword=keyword, scope=cfg.scope, roots=list(roots), hits=hits)
