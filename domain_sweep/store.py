from __future__ import annotations

import csv
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from domain_sweep.models import DiscoveryResult, RootDomain, Subdomain

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keyword TEXT NOT NULL, scope TEXT,
    started_at TEXT, finished_at TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS domains(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    domain TEXT NOT NULL,
    registered INTEGER,           -- 1 / 0 / NULL (indeterminate)
    via TEXT,
    resolves INTEGER NOT NULL,
    dns TEXT NOT NULL DEFAULT '{}',  -- JSON {a,aaaa,ns,mx}
    sources TEXT NOT NULL);       -- JSON list
CREATE TABLE IF NOT EXISTS subdomains(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id INTEGER NOT NULL REFERENCES domains(id),
    host TEXT NOT NULL,
    ips TEXT NOT NULL,            -- JSON list
    source TEXT);
CREATE TABLE IF NOT EXISTS source_hits(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    source TEXT NOT NULL, count INTEGER NOT NULL,
    truncated INTEGER NOT NULL, error TEXT);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.executescript(_SCHEMA)
    conn.commit()
    return conn


def create_run(conn: sqlite3.Connection, keyword: str, scope: str | None = None,
               status: str = "done") -> int:
    now = _now()
    cur = conn.execute(
        "INSERT INTO runs(keyword, scope, started_at, finished_at, status) VALUES (?,?,?,?,?)",
        (keyword, scope, now, now, status),
    )
    return cur.lastrowid


def add_domain(conn: sqlite3.Connection, run_id: int, r: RootDomain) -> None:
    reg = r.registration.registered
    conn.execute(
        "INSERT INTO domains(run_id, domain, registered, via, resolves, sources, dns) "
        "VALUES (?,?,?,?,?,?,?)",
        (run_id, r.domain, None if reg is None else int(reg), r.registration.via,
         int(r.dns.resolves), json.dumps(r.sources),
         json.dumps({"a": r.dns.a, "aaaa": r.dns.aaaa, "ns": r.dns.ns, "mx": r.dns.mx})),
    )


def save_discovery(conn: sqlite3.Connection, result: DiscoveryResult) -> int:
    run_id = create_run(conn, result.keyword, result.scope)
    for r in result.roots:
        add_domain(conn, run_id, r)
    for h in result.hits:
        conn.execute(
            "INSERT INTO source_hits(run_id, source, count, truncated, error) VALUES (?,?,?,?,?)",
            (run_id, h.source, h.count, int(h.truncated), h.error),
        )
    conn.commit()
    return run_id


def save_subdomains(conn: sqlite3.Connection, run_id: int, domain: str,
                    subs: list[Subdomain]) -> None:
    row = conn.execute("SELECT id FROM domains WHERE run_id=? AND domain=?",
                       (run_id, domain)).fetchone()
    if row is None:
        raise KeyError(f"domain {domain!r} not in run {run_id}")
    conn.executemany(
        "INSERT INTO subdomains(domain_id, host, ips, source) VALUES (?,?,?,?)",
        [(row[0], s.host, json.dumps(s.ips), s.source) for s in subs],
    )
    conn.commit()


def _bool_or_none(v: int | None) -> bool | None:
    return None if v is None else bool(v)


def _domains(conn: sqlite3.Connection, run_id: int) -> list[dict]:
    out = []
    for id_, domain, reg, via, resolves, sources, dns in conn.execute(
        "SELECT id, domain, registered, via, resolves, sources, dns FROM domains "
        "WHERE run_id=? ORDER BY id", (run_id,)
    ).fetchall():
        subs = [
            {"host": h, "ips": json.loads(ips), "source": s}
            for h, ips, s in conn.execute(
                "SELECT host, ips, source FROM subdomains WHERE domain_id=? ORDER BY id", (id_,))
        ]
        out.append({"domain": domain, "registered": _bool_or_none(reg), "via": via,
                    "resolves": bool(resolves), "dns": json.loads(dns), "sources": json.loads(sources),
                    "subdomains": subs})
    return out


def export_json(conn: sqlite3.Connection, run_id: int, path: Path) -> None:
    run = conn.execute("SELECT keyword, scope, started_at, finished_at, status "
                       "FROM runs WHERE id=?", (run_id,)).fetchone()
    hits = [
        {"source": s, "count": c, "truncated": bool(t), "error": e}
        for s, c, t, e in conn.execute(
            "SELECT source, count, truncated, error FROM source_hits WHERE run_id=? ORDER BY id",
            (run_id,))
    ]
    data = {
        "run": dict(zip(("keyword", "scope", "started_at", "finished_at", "status"), run)),
        "source_hits": hits,
        "domains": _domains(conn, run_id),
    }
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def export_csv(conn: sqlite3.Connection, run_id: int, path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "registered", "via", "resolves", "sources", "subdomains"])
        for d in _domains(conn, run_id):
            reg = "" if d["registered"] is None else str(d["registered"]).lower()
            w.writerow([d["domain"], reg, d["via"], str(d["resolves"]).lower(),
                        ";".join(d["sources"]), ";".join(s["host"] for s in d["subdomains"])])
