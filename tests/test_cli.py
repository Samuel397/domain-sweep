from click.testing import CliRunner

from domain_sweep import cli
from domain_sweep.models import (
    DiscoveryResult, DnsInfo, RegistrationInfo, RootDomain, SourceHit, Subdomain,
)


def _result(truncated=False):
    root = RootDomain("acme.com", ["crtsh"], RegistrationInfo(True, "rdap"), DnsInfo(True))
    return DiscoveryResult("acme", None, [root], [SourceHit("crtsh", 1, truncated=truncated)])


def _patch(monkeypatch, result, calls):
    async def fake_discover(keyword, sources, cfg):
        calls["discover"] = [s.name for s in sources]
        return result

    async def fake_enum(*a, **k):
        calls["enum"] = a
        return [Subdomain("www.acme.com", ["1.1.1.1"], "ct")]

    monkeypatch.setattr(cli, "discover_domains", fake_discover)
    monkeypatch.setattr(cli, "enumerate_subdomains", fake_enum)


def test_discover_invokes_pipeline_and_exports(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    out = tmp_path / "o.csv"
    r = CliRunner().invoke(cli.main, [
        "discover", "acme", "--db", str(tmp_path / "t.db"),
        "--out", "csv", "--out-path", str(out)])
    assert r.exit_code == 0, r.output
    assert out.exists()
    assert calls["discover"] == ["crtsh", "dnstwist"]
    assert "enum" not in calls  # motor 2 never runs from discover


def test_discover_sources_filter(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    r = CliRunner().invoke(cli.main, [
        "discover", "acme", "--db", str(tmp_path / "t.db"), "--sources", "crtsh"])
    assert r.exit_code == 0, r.output
    assert calls["discover"] == ["crtsh"]


def test_discover_warns_on_truncation(monkeypatch, tmp_path):
    _patch(monkeypatch, _result(truncated=True), {})
    r = CliRunner().invoke(cli.main, ["discover", "acme", "--db", str(tmp_path / "t.db")])
    assert r.exit_code == 0
    assert "TRUNCAD" in r.output


def test_enum_requires_explicit_domain():
    r = CliRunner().invoke(cli.main, ["enum"])
    assert r.exit_code != 0


def test_enum_runs_for_given_domain(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    db = str(tmp_path / "t.db")
    CliRunner().invoke(cli.main, ["discover", "acme", "--db", db])
    r = CliRunner().invoke(cli.main, ["enum", "acme.com", "--db", db])
    assert r.exit_code == 0, r.output
    assert calls["enum"][0] == "acme.com"


def test_enum_domain_not_in_run_shows_friendly_error(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    db = str(tmp_path / "t.db")
    CliRunner().invoke(cli.main, ["discover", "acme", "--db", db])
    r = CliRunner().invoke(cli.main, ["enum", "other.com", "--db", db])
    assert r.exit_code != 0
    assert "other.com" in r.output and "not in run" in r.output
    assert "Traceback" not in r.output
    assert not isinstance(r.exception, KeyError)
