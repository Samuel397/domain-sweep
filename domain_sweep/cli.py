"""CLI: `discover` (motor 1, passive) and `enum` (motor 2, active, explicit domain only)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import click

from domain_sweep import store
from domain_sweep.config import Config, load_config
from domain_sweep.models import DiscoveryResult, RootDomain, SourceResult
from domain_sweep.normalize import to_registrable
from domain_sweep.pipeline import discover_domains
from domain_sweep.ratelimit import HostLimiter
from domain_sweep.salesforce import SF_PATHS, SF_SANDBOXES, SfHit, probe_salesforce
from domain_sweep.sources.crtsh import crtsh_discover
from domain_sweep.sources.dnstwist_gen import DnstwistGen
from domain_sweep.sources.whoisxml import WhoisxmlDiscovery, whoisxml_subdomains
from domain_sweep.subdomains import enumerate_subdomains
from domain_sweep.verify import check_registration, resolve_dns


class _CrtshSource:
    """Adapter: crtsh_discover is a function; the pipeline wants a DiscoverySource."""

    name = "crtsh"

    def __init__(self, cfg: Config) -> None:
        self._cfg = cfg

    async def discover(self, keyword: str) -> SourceResult:
        return await crtsh_discover(keyword, self._cfg)


def _build_sources(cfg: Config) -> list:
    available = {
        "crtsh": _CrtshSource(cfg),
        "dnstwist": DnstwistGen(cfg),
        "whoisxml": WhoisxmlDiscovery(cfg),
    }
    if not cfg.enabled_sources:
        # Free sources are the default; whoisxml is paid/opt-in -> only auto-on with a key.
        default = [available["crtsh"], available["dnstwist"]]
        if cfg.whoisxml_api_key:
            default.append(available["whoisxml"])
        return default
    unknown = [n for n in cfg.enabled_sources if n not in available]
    if unknown:
        raise click.UsageError(f"unknown source(s): {', '.join(unknown)}")
    return [available[n] for n in cfg.enabled_sources]


def _summary(result: DiscoveryResult) -> None:
    click.echo(f"{'DOMAIN':40} {'REGISTERED':11} {'DNS':5} SOURCES")
    for r in result.roots:
        reg = {True: "yes", False: "no", None: "?"}[r.registration.registered]
        click.echo(f"{r.domain:40} {reg:11} {'yes' if r.dns.resolves else 'no':5} {','.join(r.sources)}")
    click.echo(f"{len(result.roots)} root domain(s)")
    for h in result.hits:
        if h.error:
            click.echo(f"source {h.source}: ERROR {h.error}", err=True)
    truncated = [h.source for h in result.hits if h.truncated]
    if truncated:
        click.secho(
            "\n*** RESULTADO TRUNCADO / INCOMPLETO *** "
            f"fonte(s): {', '.join(truncated)}. Pode haver dominios nao listados.",
            fg="red", bold=True,
        )


@click.group()
def main() -> None:
    """domain-sweep: descoberta de dominios e enumeracao de subdominios."""


@main.command()
@click.argument("keyword")
@click.option("--scope", default=None, help="Advisory scope text (logged, not a filter).")
@click.option("--db", "db", type=click.Path(path_type=Path), default=None)
@click.option("--sources", default=None, help="Comma-separated source names.")
@click.option("--out", "out", type=click.Choice(["csv", "json"]), default=None)
@click.option("--out-path", type=click.Path(path_type=Path), default=None)
def discover(keyword, scope, db, sources, out, out_path):
    """Passive discovery (motor 1). Never enumerates subdomains."""
    cfg = load_config()
    if scope is not None:
        cfg.scope = scope
    if db is not None:
        cfg.db_path = db
    if sources:
        cfg.enabled_sources = [s.strip() for s in sources.split(",") if s.strip()]
    srcs = _build_sources(cfg)
    result = asyncio.run(discover_domains(keyword, srcs, cfg))
    conn = store.init_db(cfg.db_path)
    run_id = store.save_discovery(conn, result)
    if out:
        path = out_path or Path(f"domain_sweep_run{run_id}.{out}")
        (store.export_csv if out == "csv" else store.export_json)(conn, run_id, path)
        click.echo(f"exported to {path}")
    click.echo(f"run {run_id} saved to {cfg.db_path}")
    _summary(result)


@main.command("enum")
@click.argument("domain")
@click.option("--db", "db", type=click.Path(path_type=Path), default=None)
@click.option("--run-id", type=int, default=None, help="Attach to this existing run (DOMAIN must be in it). Default: new standalone run.")
@click.option("--subfinder", is_flag=True)
@click.option("--wordlist", type=click.Path(path_type=Path), default=None)
def enum_cmd(domain, db, run_id, subfinder, wordlist):
    """Active subdomain enumeration (motor 2) for ONE explicit DOMAIN."""
    cfg = load_config()
    if db is not None:
        cfg.db_path = db
    if wordlist is not None:
        cfg.subdomain_wordlist = wordlist
    conn = store.init_db(cfg.db_path)
    domain = domain.strip().lower().rstrip(".")
    standalone = run_id is None
    root = None
    if standalone:
        # No --run-id: DOMAIN is the explicit target; give it its own fresh run.
        async def _probe_root():
            return await asyncio.gather(check_registration(domain), resolve_dns(domain))

        reg, dns = asyncio.run(_probe_root())
        root = RootDomain(domain, ["manual"], reg, dns)
    subs = asyncio.run(enumerate_subdomains(domain, cfg, use_subfinder=subfinder))
    if standalone:
        run_id = store.create_run(conn, domain, cfg.scope)
        store.add_domain(conn, run_id, root)
        conn.commit()
    try:
        store.save_subdomains(conn, run_id, domain, subs)
    except KeyError:
        raise click.UsageError(
            f"domain {domain} is not in run {run_id}; run `discover` first or check --run-id"
        )
    click.echo(f"{len(subs)} subdomain(s) for {domain} saved to run {run_id}")
    for s in subs:
        click.echo(f"{s.host:40} {','.join(s.ips)}  [{s.source}]")


@main.command("subsearch")
@click.argument("keyword")
@click.option("--out", "out", type=click.Choice(["json"]), default=None)
@click.option("--out-path", type=click.Path(path_type=Path), default=None)
def subsearch_cmd(keyword, out, out_path):
    """WhoisXML SUBDOMAIN search (paid, ~10 credits): hostnames whose subdomain label contains KEYWORD."""
    cfg = load_config()
    res = asyncio.run(whoisxml_subdomains(cfg, keyword))
    hosts = [c.host for c in res.candidates]

    async def _resolve_all():
        limiter = HostLimiter(cfg.per_host_rate, cfg.per_host_concurrency)

        async def one(h):
            return h, await limiter.run("dns", lambda h=h: resolve_dns(h))

        return await asyncio.gather(*[one(h) for h in hosts]) if hosts else []

    rows = sorted(
        (
            {"host": h, "resolves": info.resolves, "a": info.a, "root": to_registrable(h)}
            for h, info in asyncio.run(_resolve_all())
        ),
        key=lambda r: r["host"],
    )
    click.echo(f"{'HOST':48} {'DNS':5} ROOT")
    for r in rows:
        click.echo(f"{r['host']:48} {'yes' if r['resolves'] else 'no':5} {r['root'] or '?'}")
    click.echo(f"{len(hosts)} subdomain host(s)")
    if res.hit.error:
        click.echo(f"source {res.hit.source}: ERROR {res.hit.error}", err=True)
    if res.hit.truncated:
        click.secho(
            "\n*** RESULTADO TRUNCADO / INCOMPLETO *** "
            f"fonte: {res.hit.source}. Pode haver subdominios nao listados.",
            fg="red", bold=True,
        )
    if out:
        path = out_path or Path(f"subsearch_{keyword}.json")
        path.write_text(
            json.dumps({"keyword": keyword, "hosts": rows}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        click.echo(f"exported to {path}")


@main.command("sfrecon")
@click.argument("brands", nargs=-1)
@click.option("--targets", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="File with one brand/label per line (blank lines and # comments ignored).")
@click.option("--sandboxes", default=",".join(SF_SANDBOXES), show_default=True)
@click.option("--paths", default="/", show_default=True,
              help=f"Extra paths used to classify live portals (e.g. {','.join(SF_PATHS)}).")
@click.option("--out", "out", type=click.Choice(["json", "csv"]), default=None)
@click.option("--out-path", type=click.Path(path_type=Path), default=None)
def sfrecon_cmd(brands, targets, sandboxes, paths, out, out_path):
    """Discover live Salesforce Experience Cloud / Sites portals for BRANDS.

    For AUTHORIZED targets only (your own clients). Probes Salesforce's public portal
    endpoints (*.my.site.com and *.sandbox.my.site.com) over HTTP, keeping only live
    portals (learned against a non-existent-label baseline). Rate-limited.
    """
    names = [b.strip() for b in brands if b.strip()]
    if targets is not None:
        for line in targets.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                names.append(line)
    if not names:
        raise click.UsageError("no brands given (pass BRANDS and/or --targets FILE)")
    cfg = load_config()
    sbs = [s.strip() for s in sandboxes.split(",") if s.strip()]
    pths = [p.strip() for p in paths.split(",") if p.strip()] or ["/"]
    hits = asyncio.run(probe_salesforce(names, cfg, sandboxes=sbs, paths=pths))
    live = [h for h in hits if h.live]
    click.echo(f"{'BRAND':24} {'KIND':14} {'STATUS':6} {'URL':52} TITLE")
    for h in live:
        click.echo(f"{h.brand:24} {h.kind:14} {h.status!s:6} {h.url:52} {h.title or ''}")
        for su in h.site_urls:
            click.echo(f"  site: {su}")
    click.echo(f"{len(live)} live portal(s) of {len(hits)} probed")
    if any(h.site_urls for h in live):
        click.echo("\n(Experience-site URLs above = targets for an authorized guest-exposure")
        click.echo("audit, e.g. google/aura-inspector, within your engagement scope.)")
    errs = sum(1 for h in hits if h.status is None)
    if errs:
        click.secho(f"{errs} probe(s) failed (timeout/transport); result may be incomplete.",
                    fg="red", err=True)
    if out:
        import csv
        import dataclasses
        from dataclasses import asdict
        path = out_path or Path(f"sfrecon.{out}")
        rows = [asdict(h) for h in live]
        if out == "csv":
            for r in rows:
                r["site_urls"] = ";".join(r["site_urls"])
        if out == "json":
            path.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            with path.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=[f.name for f in dataclasses.fields(SfHit)])
                w.writeheader()
                w.writerows(rows)
        click.echo(f"exported to {path}")
