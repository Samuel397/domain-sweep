import asyncio

import httpx
import pytest

from domain_sweep import subdomains
from domain_sweep.config import Config
from domain_sweep.models import DnsInfo, SourceHit, SourceResult, Candidate
from domain_sweep.sources import enrichment


@pytest.fixture
def fakes(monkeypatch, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("mail\nghost\n# c\n\n")
    cfg = Config(subdomain_wordlist=wl, per_host_rate=1000, per_host_concurrency=4)
    state = {"ct": ["api.x.com", "*.api.x.com", "other.com"], "otx": ["api.x.com"],
             "ht": [], "resolves": {"api.x.com": ["1.1.1.1"], "mail.x.com": ["2.2.2.2"]}}

    async def fake_ct(kw, c):
        return SourceResult([Candidate(h, "crtsh") for h in state["ct"]], SourceHit("crtsh", 1))

    async def fake_otx(d, c):
        return state["otx"]

    async def fake_ht(d, c):
        return state["ht"]

    async def fake_resolve(host):
        ips = state["resolves"].get(host)
        return DnsInfo(resolves=bool(ips), a=ips or [])

    monkeypatch.setattr(subdomains, "crtsh_discover", fake_ct)
    monkeypatch.setattr(subdomains, "otx_subdomains", fake_otx)
    monkeypatch.setattr(subdomains, "hackertarget_subdomains", fake_ht)
    monkeypatch.setattr(subdomains, "resolve_dns", fake_resolve)
    return cfg, state


async def test_enumerate_merges_and_dedupes(fakes):
    cfg, _ = fakes
    out = await subdomains.enumerate_subdomains("x.com", cfg)
    assert sorted(s.host for s in out) == ["api.x.com", "mail.x.com"]
    api = next(s for s in out if s.host == "api.x.com")
    assert api.ips == ["1.1.1.1"] and api.source == "crtsh"


async def test_brute_only_keeps_resolving(fakes):
    cfg, state = fakes
    state["ct"], state["otx"] = [], []
    out = await subdomains.enumerate_subdomains("x.com", cfg)
    assert [s.host for s in out] == ["mail.x.com"]
    assert out[0].source == "brute"


class FakeProc:
    def __init__(self, out=b"", hang=False):
        self.out, self.hang, self.killed = out, hang, False

    async def communicate(self):
        if self.hang:
            await asyncio.sleep(10)
        return self.out, b""

    def kill(self):
        self.killed = True


def _patch_spawn(monkeypatch, proc):
    calls = []

    async def fake_exec(*a, **k):
        calls.append(a)
        return proc

    monkeypatch.setattr(subdomains.asyncio, "create_subprocess_exec", fake_exec)
    return calls


async def test_subfinder_hook_absent_is_noop(fakes, monkeypatch):
    cfg, _ = fakes
    monkeypatch.setattr(subdomains.shutil, "which", lambda n: None)
    calls = _patch_spawn(monkeypatch, FakeProc(b"zzz.x.com\n"))
    out = await subdomains.enumerate_subdomains("x.com", cfg, use_subfinder=True)
    assert calls == []
    assert sorted(s.host for s in out) == ["api.x.com", "mail.x.com"]


async def test_subfinder_present_includes_its_hosts(fakes, monkeypatch):
    cfg, state = fakes
    state["resolves"]["sf.x.com"] = ["3.3.3.3"]
    monkeypatch.setattr(subdomains.shutil, "which", lambda n: "/bin/subfinder")
    calls = _patch_spawn(monkeypatch, FakeProc(b"sf.x.com\n"))
    out = await subdomains.enumerate_subdomains("x.com", cfg, use_subfinder=True)
    assert len(calls) == 1
    sf = next(s for s in out if s.host == "sf.x.com")
    assert sf.source == "subfinder"


async def test_subfinder_timeout_returns_empty(monkeypatch):
    proc = FakeProc(hang=True)
    _patch_spawn(monkeypatch, proc)
    monkeypatch.setattr(subdomains.shutil, "which", lambda n: "/bin/subfinder")
    monkeypatch.setattr(subdomains, "_SUBFINDER_TIMEOUT_S", 0.05)
    assert await subdomains._subfinder("x.com") == []
    assert proc.killed


async def test_wildcard_drops_brute_false_positives(fakes, monkeypatch):
    cfg, state = fakes
    wl_ip = ["9.9.9.9"]
    state["ct"], state["otx"] = ["real.x.com", "wild.x.com"], []
    # any label not explicitly known resolves to the wildcard IP
    known = {"real.x.com": ["4.4.4.4"], "wild.x.com": wl_ip, "ghost.x.com": ["5.5.5.5"]}

    async def fake_resolve(host):
        ips = known.get(host, wl_ip)
        return DnsInfo(resolves=True, a=ips)

    monkeypatch.setattr(subdomains, "resolve_dns", fake_resolve)
    out = await subdomains.enumerate_subdomains("x.com", cfg)
    got = {s.host: s.source for s in out}
    # CT host with wildcard IP kept; distinct-IP brute host kept; mail (wildcard IP) dropped
    assert got == {"real.x.com": "crtsh", "wild.x.com": "crtsh", "ghost.x.com": "brute"}


class _BoomClient:
    def __init__(self, *a, **k): pass
    async def __aenter__(self): return self
    async def __aexit__(self, *a): return False
    async def get(self, *a, **k): raise httpx.ConnectError("boom")


class _Resp500:
    text = "x"
    def raise_for_status(self):
        raise httpx.HTTPStatusError("500", request=None, response=None)


class _Client500(_BoomClient):
    async def get(self, *a, **k): return _Resp500()


@pytest.mark.parametrize("client", [_BoomClient, _Client500])
async def test_enrichment_errors_return_empty(monkeypatch, client):
    monkeypatch.setattr(enrichment.httpx, "AsyncClient", client)
    cfg = Config()
    assert await enrichment.otx_subdomains("x.com", cfg) == []
    assert await enrichment.hackertarget_subdomains("x.com", cfg) == []


async def test_enumerate_survives_enrichment_failure(fakes, monkeypatch):
    cfg, _ = fakes
    monkeypatch.setattr(enrichment.httpx, "AsyncClient", _BoomClient)
    monkeypatch.setattr(subdomains, "otx_subdomains", enrichment.otx_subdomains)
    monkeypatch.setattr(subdomains, "hackertarget_subdomains", enrichment.hackertarget_subdomains)
    out = await subdomains.enumerate_subdomains("x.com", cfg)
    assert sorted(s.host for s in out) == ["api.x.com", "mail.x.com"]


async def test_ct_uses_short_timeouts(fakes, monkeypatch):
    cfg, _ = fakes
    seen = {}

    async def spy_ct(kw, c):
        seen["pg"], seen["retries"] = c.crtsh_pg_timeout_s, c.retry_attempts
        return SourceResult([], SourceHit("crtsh", 0))

    monkeypatch.setattr(subdomains, "crtsh_discover", spy_ct)
    await subdomains.enumerate_subdomains("x.com", cfg)
    assert seen["pg"] == subdomains._CT_PG_TIMEOUT_S < cfg.crtsh_pg_timeout_s
    assert seen["retries"] == 1
    assert cfg.crtsh_pg_timeout_s == 25  # caller's cfg untouched


async def test_slow_ct_is_bounded_and_does_not_block_others(fakes, monkeypatch):
    cfg, _ = fakes
    monkeypatch.setattr(subdomains, "_CT_TOTAL_TIMEOUT_S", 0.05)

    async def hang_ct(kw, c):
        await asyncio.sleep(30)

    monkeypatch.setattr(subdomains, "crtsh_discover", hang_ct)
    out = await asyncio.wait_for(subdomains.enumerate_subdomains("x.com", cfg), 5)
    assert sorted(s.host for s in out) == ["api.x.com", "mail.x.com"]  # otx + brute survive


async def test_sources_run_concurrently(fakes, monkeypatch):
    cfg, _ = fakes
    started, gate = [], asyncio.Event()

    async def slow(name, ret):
        started.append(name)
        if len(started) == 3:
            gate.set()
        await asyncio.wait_for(gate.wait(), 2)  # deadlocks (-> timeout) if sequential
        return ret

    async def ct(kw, c):
        await slow("ct", None)
        return SourceResult([Candidate("api.x.com", "crtsh")], SourceHit("crtsh", 1))

    async def otx(d, c):
        return await slow("otx", ["api.x.com"])

    async def ht(d, c):
        return await slow("ht", [])

    monkeypatch.setattr(subdomains, "crtsh_discover", ct)
    monkeypatch.setattr(subdomains, "otx_subdomains", otx)
    monkeypatch.setattr(subdomains, "hackertarget_subdomains", ht)
    out = await subdomains.enumerate_subdomains("x.com", cfg)
    assert sorted(started) == ["ct", "ht", "otx"]
    assert "api.x.com" in [s.host for s in out]


async def test_one_source_raising_does_not_abort(fakes, monkeypatch):
    cfg, _ = fakes

    async def bad(d, c):
        raise RuntimeError("boom")

    monkeypatch.setattr(subdomains, "otx_subdomains", bad)
    out = await subdomains.enumerate_subdomains("x.com", cfg)
    assert sorted(s.host for s in out) == ["api.x.com", "mail.x.com"]
