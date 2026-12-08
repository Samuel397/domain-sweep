import asyncio

import pytest

from domain_sweep import pipeline
from domain_sweep.config import Config
from domain_sweep.models import (
    Candidate,
    DnsInfo,
    RegistrationInfo,
    SourceHit,
    SourceResult,
)


class FakeSource:
    def __init__(self, name, hosts=(), truncated=False, exc=None):
        self.name = name
        self.hosts = list(hosts)
        self.truncated = truncated
        self.exc = exc

    async def discover(self, keyword):
        if self.exc:
            raise self.exc
        return SourceResult(
            [Candidate(h, self.name) for h in self.hosts],
            SourceHit(self.name, len(self.hosts), truncated=self.truncated),
        )


@pytest.fixture
def fakes(monkeypatch):
    state = {"reg": [], "dns": [], "active": 0, "peak": 0}

    async def reg(domain):
        state["reg"].append(domain)
        state["active"] += 1
        state["peak"] = max(state["peak"], state["active"])
        await asyncio.sleep(0)
        state["active"] -= 1
        return RegistrationInfo(True, "rdap")

    async def dns(host):
        state["dns"].append(host)
        return DnsInfo(True)

    monkeypatch.setattr(pipeline, "check_registration", reg)
    monkeypatch.setattr(pipeline, "resolve_dns", dns)
    return state


def cfg(**kw):
    return Config(per_host_rate=100000.0, per_host_concurrency=kw.pop("c", 4), **kw)


async def test_pipeline_merges_dedupes_and_verifies(fakes):
    s1 = FakeSource("a", ["a.exemplo.com"])
    s2 = FakeSource("b", ["exemplo.com"])
    res = await pipeline.discover_domains("kw", [s1, s2], cfg(scope="acme"))
    assert [r.domain for r in res.roots] == ["exemplo.com"]
    assert res.roots[0].sources == ["a", "b"]
    assert fakes["reg"] == ["exemplo.com"] and fakes["dns"] == ["exemplo.com"]
    assert res.scope == "acme" and res.keyword == "kw"


async def test_pipeline_survives_source_error(fakes):
    ok = FakeSource("ok", ["x.com"])
    bad = FakeSource("bad", exc=RuntimeError("boom"))
    res = await pipeline.discover_domains("kw", [bad, ok], cfg())
    assert [r.domain for r in res.roots] == ["x.com"]
    by = {h.source: h for h in res.hits}
    assert by["bad"].error == "boom" and by["bad"].count == 0
    assert by["ok"].error is None


async def test_pipeline_propagates_truncation(fakes):
    res = await pipeline.discover_domains(
        "kw", [FakeSource("t", ["x.com"], truncated=True), FakeSource("u", ["y.com"])], cfg()
    )
    by = {h.source: h for h in res.hits}
    assert by["t"].truncated is True and by["u"].truncated is False


async def test_pipeline_handles_thousands(fakes):
    hosts = [f"w{i}.d{i % 3000}.com" for i in range(5000)]
    res = await pipeline.discover_domains("kw", [FakeSource("big", hosts)], cfg(c=4))
    assert len(res.roots) == 3000
    assert len(fakes["reg"]) == 3000 and len(set(fakes["reg"])) == 3000
    assert fakes["peak"] <= 4


async def test_pipeline_isolates_root_verification_failure(fakes, monkeypatch):
    async def reg(domain):
        if domain == "bad.com":
            raise RuntimeError("boom")
        return RegistrationInfo(True, "rdap")

    monkeypatch.setattr(pipeline, "check_registration", reg)
    res = await pipeline.discover_domains(
        "kw", [FakeSource("s", ["good.com", "bad.com", "other.com"])], cfg()
    )
    by = {r.domain: r for r in res.roots}
    assert set(by) == {"good.com", "bad.com", "other.com"}
    assert by["bad.com"].registration.registered is None
    assert by["bad.com"].dns.resolves is False
    assert by["bad.com"].sources == ["s"]
    assert by["good.com"].registration.registered is True
    assert by["other.com"].registration.registered is True
