import json

from domain_sweep.models import (
    DiscoveryResult, DnsInfo, RegistrationInfo, RootDomain, SourceHit, Subdomain,
)
from domain_sweep.store import (
    export_csv, export_json, init_db, save_discovery, save_subdomains,
)


def sample_result():
    return DiscoveryResult(
        keyword="exemplo",
        scope="br",
        roots=[
            RootDomain("exemplo.com", ["crtsh"], RegistrationInfo(True, "rdap"),
                       DnsInfo(True, a=["1.2.3.4"])),
            RootDomain("exemplo.net", ["dnstwist"], RegistrationInfo(None, "none"),
                       DnsInfo(False)),
        ],
        hits=[SourceHit("crtsh", 2, truncated=True), SourceHit("dnstwist", 0, error="x")],
    )


def test_roundtrip_discovery(tmp_path):
    conn = init_db(tmp_path / "d.db")
    rid = save_discovery(conn, sample_result())
    rows = conn.execute("select domain, registered from domains where run_id=?", (rid,)).fetchall()
    assert ("exemplo.com", 1) in [(r[0], r[1]) for r in rows]


def test_registered_none_persists_as_null(tmp_path):
    conn = init_db(tmp_path / "d.db")
    rid = save_discovery(conn, sample_result())
    v = conn.execute("select registered from domains where run_id=? and domain='exemplo.net'",
                     (rid,)).fetchone()[0]
    assert v is None


def test_export_json_has_hits_and_truncation(tmp_path):
    conn = init_db(tmp_path / "d.db")
    rid = save_discovery(conn, sample_result())
    save_subdomains(conn, rid, "exemplo.com", [Subdomain("www.exemplo.com", ["1.2.3.4"], "crtsh")])
    out = tmp_path / "o.json"
    export_json(conn, rid, out)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert {"source": "crtsh", "count": 2, "truncated": True, "error": None} in data["source_hits"]
    by = {d["domain"]: d for d in data["domains"]}
    assert by["exemplo.net"]["registered"] is None
    assert by["exemplo.com"]["registered"] is True
    assert by["exemplo.com"]["subdomains"][0]["host"] == "www.exemplo.com"


def test_export_csv(tmp_path):
    conn = init_db(tmp_path / "d.db")
    rid = save_discovery(conn, sample_result())
    out = tmp_path / "o.csv"
    export_csv(conn, rid, out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("domain,registered")
    assert len(lines) == 3


def test_export_json_carries_dns_records(tmp_path):
    conn = init_db(tmp_path / "d.db")
    res = sample_result()
    res.roots[0].dns = DnsInfo(True, a=["1.2.3.4"], aaaa=["::1"], ns=["ns1.x.com"], mx=["mx.x.com"])
    rid = save_discovery(conn, res)
    out = tmp_path / "o.json"
    export_json(conn, rid, out)
    by = {d["domain"]: d for d in json.loads(out.read_text(encoding="utf-8"))["domains"]}
    assert by["exemplo.com"]["dns"] == {"a": ["1.2.3.4"], "aaaa": ["::1"],
                                        "ns": ["ns1.x.com"], "mx": ["mx.x.com"]}
    assert by["exemplo.net"]["dns"] == {"a": [], "aaaa": [], "ns": [], "mx": []}


def test_registered_false_roundtrips_as_false(tmp_path):
    conn = init_db(tmp_path / "d.db")
    res = sample_result()
    res.roots[1].registration = RegistrationInfo(False, "rdap")
    rid = save_discovery(conn, res)
    raw = conn.execute("select registered from domains where run_id=? and domain='exemplo.net'",
                       (rid,)).fetchone()[0]
    assert raw == 0 and raw is not None
    out = tmp_path / "o.json"
    export_json(conn, rid, out)
    by = {d["domain"]: d for d in json.loads(out.read_text(encoding="utf-8"))["domains"]}
    assert by["exemplo.net"]["registered"] is False
