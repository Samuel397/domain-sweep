from __future__ import annotations

import asyncio
import queue

import dnstwist

from domain_sweep.config import Config
from domain_sweep.models import Candidate, SourceHit, SourceResult

# NOTE: dnstwist resolves permutations with its own thread pool and the system
# resolver, OUTSIDE the project HostLimiter. Accepted Fase-1 limitation: the
# `permutation_cap` bounds the volume. Making _THREADS configurable is deferred to Fase 2.
_THREADS = 20


def _permute(keyword: str, tlds: list[str]) -> list[dict]:
    """Generate permutations of `keyword` (as the label under .com) plus TLD swaps."""
    fuzzer = dnstwist.Fuzzer(f"{keyword}.com", tld_dictionary=list(tlds))
    fuzzer.generate()
    return [p for p in fuzzer.permutations() if p.get("fuzzer") != "*original"]


def _resolve(perms: list[dict]) -> list[dict]:
    """Resolve permutations with dnstwist's own DNS scanner (blocking)."""
    jobs: queue.Queue = queue.Queue()
    for p in perms:
        jobs.put(p)
    threads = []
    for i in range(min(_THREADS, max(1, len(perms)))):
        t = dnstwist.Scanner(jobs)
        t.id = i
        t.option_extdns = True
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    return perms


def _registered(entry: dict) -> bool:
    for key in ("dns_a", "dns_aaaa", "dns_ns"):
        vals = [v for v in (entry.get(key) or []) if v != "!ServFail"]
        if vals:
            return True
    return False


class DnstwistGen:
    name = "dnstwist"

    def __init__(self, cfg: Config):
        self.cfg = cfg

    async def discover(self, keyword: str) -> SourceResult:
        perms = await asyncio.to_thread(_permute, keyword, self.cfg.tlds)
        truncated = len(perms) > self.cfg.permutation_cap
        perms = perms[: self.cfg.permutation_cap]
        resolved = await asyncio.to_thread(_resolve, perms)
        hosts = [e["domain"] for e in resolved if _registered(e)]
        return SourceResult(
            candidates=[Candidate(host=h, source=self.name) for h in hosts],
            hit=SourceHit(source=self.name, count=len(hosts), truncated=truncated),
        )
