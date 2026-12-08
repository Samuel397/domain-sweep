from click.testing import CliRunner

from domain_sweep import cli, store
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

    async def fake_reg(domain):
        calls.setdefault("reg", []).append(domain)
        return RegistrationInfo(True, "rdap")

    async def fake_dns(host):
        return DnsInfo(True, a=["9.9.9.9"])

    monkeypatch.setattr(cli, "check_registration", fake_reg)
    monkeypatch.setattr(cli, "resolve_dns", fake_dns)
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


def test_enum_standalone_creates_run_and_saves(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    db = tmp_path / "t.db"
    r = CliRunner().invoke(cli.main, ["enum", "acme.com", "--db", str(db)])  # no discover, no run
    assert r.exit_code == 0, r.output
    assert calls["enum"][0] == "acme.com" and calls["reg"] == ["acme.com"]
    conn = store.init_db(db)
    run = conn.execute("SELECT id, keyword, status FROM runs").fetchall()
    assert len(run) == 1 and run[0][1:] == ("acme.com", "done")
    dom = conn.execute("SELECT domain, registered, resolves FROM domains WHERE run_id=?", (run[0][0],)).fetchall()
    assert dom == [("acme.com", 1, 1)]
    assert conn.execute("SELECT host FROM subdomains").fetchall() == [("www.acme.com",)]


def test_enum_standalone_creates_new_run_even_if_runs_exist(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    db = tmp_path / "t.db"
    CliRunner().invoke(cli.main, ["discover", "acme", "--db", str(db)])
    r = CliRunner().invoke(cli.main, ["enum", "other.com", "--db", str(db)])
    assert r.exit_code == 0, r.output
    conn = store.init_db(db)
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2
    assert calls["enum"][0] == "other.com"


def test_enum_with_run_id_uses_existing_run(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    db = tmp_path / "t.db"
    CliRunner().invoke(cli.main, ["discover", "acme", "--db", str(db)])
    r = CliRunner().invoke(cli.main, ["enum", "acme.com", "--db", str(db), "--run-id", "1"])
    assert r.exit_code == 0, r.output
    conn = store.init_db(db)
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    assert "reg" not in calls  # no root probing when attaching to an existing run


def test_enum_run_id_domain_not_in_run_shows_friendly_error(monkeypatch, tmp_path):
    calls = {}
    _patch(monkeypatch, _result(), calls)
    db = tmp_path / "t.db"
    CliRunner().invoke(cli.main, ["discover", "acme", "--db", str(db)])
    r = CliRunner().invoke(cli.main, ["enum", "other.com", "--db", str(db), "--run-id", "1"])
    assert r.exit_code != 0
    assert "other.com" in r.output and "not in run" in r.output
    assert "Traceback" not in r.output
    assert not isinstance(r.exception, KeyError)
    conn = store.init_db(db)
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1  # nothing silently created


def test_subsearch_lists_subdomain_hosts(monkeypatch):
    from domain_sweep.models import Candidate, SourceHit, SourceResult

    async def fake_sub(cfg, keyword):
        assert keyword == "consultabeneficio"
        return SourceResult(
            [Candidate("consultabeneficio.cvmm001.com", "whoisxml-sub")],
            SourceHit("whoisxml-sub", 1, truncated=False),
        )

    async def fake_dns(host):
        return DnsInfo(True, a=["1.2.3.4"])

    monkeypatch.setattr(cli, "whoisxml_subdomains", fake_sub)
    monkeypatch.setattr(cli, "resolve_dns", fake_dns)
    r = CliRunner().invoke(cli.main, ["subsearch", "consultabeneficio"])
    assert r.exit_code == 0, r.output
    assert "consultabeneficio.cvmm001.com" in r.output
    assert "cvmm001.com" in r.output  # eTLD+1 shown as ROOT
    assert "1 subdomain host(s)" in r.output
