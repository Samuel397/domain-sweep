import pytest

from domain_sweep.config import Config
from domain_sweep.sources import dnstwist_gen
from domain_sweep.sources.dnstwist_gen import DnstwistGen


class FakeDnstwist:
    def __init__(self):
        self.results = []
        self.permutations = []
        self.resolved_input = None


@pytest.fixture
def fake_dnstwist(monkeypatch):
    f = FakeDnstwist()

    def permute(keyword, tlds):
        return list(f.permutations) or [{"domain": r["domain"]} for r in f.results]

    def resolve(perms):
        f.resolved_input = perms
        wanted = {p["domain"] for p in perms}
        return [r for r in f.results if r["domain"] in wanted]

    monkeypatch.setattr(dnstwist_gen, "_permute", permute)
    monkeypatch.setattr(dnstwist_gen, "_resolve", resolve)
    return f


async def test_only_registered_permutations_returned(fake_dnstwist):
    fake_dnstwist.results = [
        {"domain": "exemp1o.com", "dns_a": ["1.2.3.4"]},
        {"domain": "exemplo.net", "dns_a": []},
    ]
    res = await DnstwistGen(Config()).discover("exemplo")
    assert [c.host for c in res.candidates] == ["exemp1o.com"]
    assert res.candidates[0].source == "dnstwist"
    assert res.hit.count == 1
    assert res.hit.truncated is False


async def test_permutation_cap_respected(fake_dnstwist):
    fake_dnstwist.permutations = [{"domain": f"ex{i}.com"} for i in range(10)]
    fake_dnstwist.results = [{"domain": f"ex{i}.com", "dns_a": ["1.1.1.1"]} for i in range(10)]
    res = await DnstwistGen(Config(permutation_cap=3)).discover("exemplo")
    assert len(fake_dnstwist.resolved_input) == 3
    assert res.hit.truncated is True
    assert res.hit.count == 3


async def test_servfail_and_original_dropped(fake_dnstwist):
    fake_dnstwist.results = [
        {"domain": "a.com", "dns_a": ["!ServFail"]},
        {"domain": "b.com", "dns_ns": ["ns1.b.com"]},
    ]
    res = await DnstwistGen(Config()).discover("exemplo")
    assert [c.host for c in res.candidates] == ["b.com"]


def test_permute_real_fuzzer_drops_original_and_is_offline():
    perms = dnstwist_gen._permute("exemplo", ["net"])
    assert perms
    assert all(p.get("fuzzer") != "*original" for p in perms)
    assert "exemplo.com" not in [p["domain"] for p in perms]
