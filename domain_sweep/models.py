from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SourceHit:
    source: str
    count: int
    truncated: bool = False
    error: str | None = None


@dataclass
class Candidate:
    host: str
    source: str


@dataclass
class SourceResult:
    candidates: list[Candidate]
    hit: SourceHit


@dataclass
class DnsInfo:
    resolves: bool
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)


@dataclass
class RegistrationInfo:
    registered: bool | None  # None = indeterminate
    via: str  # "rdap" | "whois" | "none"


@dataclass
class RootDomain:
    domain: str
    sources: list[str]
    registration: RegistrationInfo
    dns: DnsInfo


@dataclass
class DiscoveryResult:
    keyword: str
    scope: str | None
    roots: list[RootDomain]
    hits: list[SourceHit]


@dataclass
class Subdomain:
    host: str
    ips: list[str]
    source: str
