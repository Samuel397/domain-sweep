import httpx
from click.testing import CliRunner

from domain_sweep import cli, config, salesforce
from domain_sweep.salesforce import SfHit, brand_to_labels

LIVE_BODY = "<html><head><title>Login | Acme</title></head><body>" + "x" * 6000 + "</body></html>"
DEAD_BODY = "<html><body>" + "e" * 1850 + "</body></html>"


def _cfg():
    c = config.Config()
    c.per_host_rate = 1000.0
    c.per_host_concurrency = 8
    return c


def _inject(monkeypatch, handler):
    monkeypatch.setattr(
        salesforce, "_make_client",
        lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(handler), timeout=5, follow_redirects=True),
    )


def _handler(live_hosts, seen=None):
    def h(req):
        if seen is not None:
            seen.append(str(req.url))
        if req.url.host in live_hosts:
            return httpx.Response(200, text=LIVE_BODY)
        return httpx.Response(502, text=DEAD_BODY)
    return h


def test_labels_accents_primary_acronym():
    labels = brand_to_labels("Hospital Sírio-Libanês")
    assert labels[0] == "hospitalsiriolibanes"
    assert "hsl" in labels
    assert "hospital-sirio-libanes" in labels
    assert "siriolibanes" in labels  # generic leading word dropped
    assert len(labels) == len(set(labels))


def test_labels_bare_label_asis():
    assert brand_to_labels("acme")[0] == "acme"
    assert "hsl" not in brand_to_labels("acme")


async def test_prod_live(monkeypatch):
    _inject(monkeypatch, _handler({"acme.my.site.com"}))
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=["uat"])
    by = {(h.label, h.kind): h for h in hits}
    h = by[("acme", "prod")]
    assert h.live and h.status == 200 and h.title == "Login | Acme"
    assert h.classification == "login"
    assert by[("acme", "sandbox:uat")].live is False


async def test_sandbox_live(monkeypatch):
    _inject(monkeypatch, _handler({"acme--uat.sandbox.my.site.com"}))
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=["uat", "full"])
    live = [h for h in hits if h.live]
    assert [h.kind for h in live] == ["sandbox:uat"]
    assert live[0].url == "https://acme--uat.sandbox.my.site.com/"


async def test_nonexistent_not_live_and_baseline_probed(monkeypatch):
    seen = []
    _inject(monkeypatch, _handler(set(), seen))
    hits = await salesforce.probe_salesforce(["ghost"], _cfg(), sandboxes=["uat"])
    assert hits and all(not h.live for h in hits)
    assert all(h.status == 502 for h in hits)
    assert any(".sandbox.my.site.com" in u and "ghost" not in u for u in seen)  # baseline


async def test_wildcard_baseline_same_as_candidate_not_live(monkeypatch):
    # every host answers the identical 200+title page -> indistinguishable from baseline
    _inject(monkeypatch, lambda req: httpx.Response(200, text=LIVE_BODY))
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=["uat"])
    assert hits and all(not h.live for h in hits)


async def test_5xx_retried_once(monkeypatch):
    calls = {"n": 0}

    def h(req):
        if req.url.host == "acme.my.site.com":
            if req.url.path != "/":
                return httpx.Response(404, text="nf")
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(503, text=DEAD_BODY)
            return httpx.Response(200, text=LIVE_BODY)
        return httpx.Response(502, text=DEAD_BODY)

    _inject(monkeypatch, h)
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=[])
    assert hits[0].live and calls["n"] == 2


async def test_transport_error_never_raises(monkeypatch):
    def h(req):
        raise httpx.ConnectTimeout("boom")

    _inject(monkeypatch, h)
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=["uat"])
    assert hits and all(x.status is None and not x.live for x in hits)


def test_cli_sfrecon_lists_live(monkeypatch, tmp_path):
    async def fake(brands, cfg, **kw):
        assert brands == ["Acme", "Beta"]
        assert kw["sandboxes"] == ["uat"]
        return [
            SfHit("Acme", "acme", "prod", "https://acme.my.site.com/", 200,
                  "https://acme.my.site.com/vforcesite/login", "Login | Acme", "login", True),
            SfHit("Beta", "beta", "prod", "https://beta.my.site.com/", 502, None, None, "portal", False),
        ]

    monkeypatch.setattr(cli, "probe_salesforce", fake)
    f = tmp_path / "t.txt"
    f.write_text("# c\n\nBeta\n", encoding="utf-8")
    out = tmp_path / "o.json"
    r = CliRunner().invoke(cli.main, ["sfrecon", "Acme", "--targets", str(f),
                                      "--sandboxes", "uat", "--out", "json", "--out-path", str(out)])
    assert r.exit_code == 0, r.output
    assert "acme.my.site.com" in r.output and "beta.my.site.com" not in r.output
    assert "1 live" in r.output
    assert "acme.my.site.com" in out.read_text(encoding="utf-8")


def test_cli_sfrecon_requires_brands():
    r = CliRunner().invoke(cli.main, ["sfrecon"])
    assert r.exit_code != 0


# ---- site-path discovery, aura presence, retry ----
SITE_BODY = "<html><head><title>Hospital Sirio</title></head><body>" + "y" * 20000 + "</body></html>"


def _org_handler(root_html, site_paths, seen=None):
    def h(req):
        if seen is not None:
            seen.append(str(req.url))
        if req.url.host != "acme.my.site.com":
            return httpx.Response(502, text=DEAD_BODY)
        path = req.url.path
        if path == "/":
            return httpx.Response(200, text=root_html)
        if path in site_paths:
            return httpx.Response(200, text=SITE_BODY)
        return httpx.Response(404, text="<html><title>Not found</title></html>")
    return h


async def test_site_prefix_parsed_from_html(monkeypatch):
    seen = []
    root = LIVE_BODY.replace("</body>", '<script>{"pathPrefix":"/siriolibanes"}</script></body>')
    _inject(monkeypatch, _org_handler(root, {"/siriolibanes/s/"}, seen=seen))
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=[])
    h = hits[0]
    assert h.site_urls == ["https://acme.my.site.com/siriolibanes/s/"]
    assert h.classification == "experience-site"
    assert not any("/customer/s/" in u for u in seen)  # parsed prefix is authoritative


async def test_site_prefix_via_brand_slug_candidate(monkeypatch):
    # "Hospital Acme" -> labels include "acme" (live org) and acronym "ha" (site prefix)
    _inject(monkeypatch, _org_handler(LIVE_BODY, {"/ha/s/"}))
    hits = await salesforce.probe_salesforce(["Hospital Acme"], _cfg(), sandboxes=[])
    live = [h for h in hits if h.live]
    assert [h.label for h in live] == ["acme"]
    assert live[0].site_urls == ["https://acme.my.site.com/ha/s/"]


async def test_site_candidate_from_slug_and_wordlist(monkeypatch):
    _inject(monkeypatch, _org_handler(LIVE_BODY, {"/portal/s/"}))
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=[])
    assert hits[0].site_urls == ["https://acme.my.site.com/portal/s/"]
    _inject(monkeypatch, _org_handler(LIVE_BODY, {"/acme/s/"}))
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=[])
    assert hits[0].site_urls == ["https://acme.my.site.com/acme/s/"]


async def test_login_page_is_not_experience_site(monkeypatch):
    def h(req):
        if req.url.host != "acme.my.site.com":
            return httpx.Response(502, text=DEAD_BODY)
        return httpx.Response(200, text=LIVE_BODY)  # every path = the same login page

    _inject(monkeypatch, h)
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=[])
    assert hits[0].live and hits[0].site_urls == []
    assert hits[0].classification != "experience-site"


async def test_transport_error_retried_once(monkeypatch):
    calls = {"n": 0}

    def h(req):
        if req.url.host == "acme.my.site.com" and req.url.path == "/":
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ReadTimeout("slow")
            return httpx.Response(200, text=LIVE_BODY)
        return httpx.Response(502, text=DEAD_BODY)

    _inject(monkeypatch, h)
    hits = await salesforce.probe_salesforce(["acme"], _cfg(), sandboxes=[])
    assert hits[0].live and calls["n"] == 2


def test_cli_shows_sites_and_exports(monkeypatch, tmp_path):
    async def fake(brands, cfg, **kw):
        return [SfHit("Acme", "acme", "prod", "https://acme.my.site.com/", 200, None, "T",
                      "experience-site", True, ["https://acme.my.site.com/acme/s/"])]

    monkeypatch.setattr(cli, "probe_salesforce", fake)
    out = tmp_path / "o.csv"
    r = CliRunner().invoke(cli.main, ["sfrecon", "Acme", "--out", "csv", "--out-path", str(out)])
    assert r.exit_code == 0, r.output
    assert "/acme/s/" in r.output
    txt = out.read_text(encoding="utf-8")
    assert "site_urls" in txt and "/acme/s/" in txt
