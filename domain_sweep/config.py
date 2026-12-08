from __future__ import annotations

import os
import types
import typing
from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml


@dataclass
class Config:
    crtsh_pg_timeout_s: float = 25
    per_host_rate: float = 2.0
    per_host_concurrency: int = 4
    retry_attempts: int = 3
    permutation_cap: int = 5000
    tlds: list[str] = field(
        default_factory=lambda: ["com", "net", "org", "io", "co", "app", "dev", "br", "com.br"]
    )
    subdomain_wordlist: Path = Path("wordlists/subdomains.txt")
    enabled_sources: list[str] = field(default_factory=list)
    db_path: Path = Path("domain_sweep.db")
    scope: str | None = None
    whoisxml_api_key: str | None = None
    whoisxml_max_pages: int = 3


def _coerce(tp, value):
    """Coerce a raw (YAML or env string) value to the field type."""
    origin = typing.get_origin(tp)
    if origin in (typing.Union, types.UnionType):
        args = [a for a in typing.get_args(tp) if a is not type(None)]
        if value is None or (isinstance(value, str) and value.lower() in ("", "none", "null")):
            return None
        return _coerce(args[0], value)
    if origin is list:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return list(value)
    if tp is Path:
        return Path(value)
    if tp is float:
        return float(value)
    if tp is int:
        return int(value)
    return value


def load_config(path: Path | None = None) -> Config:
    """Defaults < YAML file < DOMAIN_SWEEP_<FIELD> env vars."""
    hints = typing.get_type_hints(Config)
    values: dict = {}
    if path is not None:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        for f in fields(Config):
            if f.name in data:
                values[f.name] = _coerce(hints[f.name], data[f.name])
    for f in fields(Config):
        env = os.environ.get(f"DOMAIN_SWEEP_{f.name.upper()}")
        if env is not None:
            values[f.name] = _coerce(hints[f.name], env)
    return Config(**values)
