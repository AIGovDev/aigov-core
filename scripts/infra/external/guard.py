"""Fail-closed environment guard for destructive external-host validation.

Nothing destructive runs unless every check here passes. The guard refuses by default: a missing or
unexpected value is an error, never a skip. It cannot prove that a machine is disposable; it proves that
the operator has named each machine as disposable and that the names match the expected private topology.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from urllib.parse import urlparse

DESTRUCTIVE_TOKEN = "yes-disposable-test-resources"
SSH_PREFIX = "aigov-test-"


class GuardError(RuntimeError):
    """Raised for any configuration that is not explicitly safe."""


@dataclass(frozen=True)
class Host:
    name: str        # logical name, for example core-a
    address: str     # private IPv4 used for SSH and for the Core URL
    ssh_user: str


@dataclass(frozen=True)
class Config:
    hosts: tuple[Host, ...]
    core_urls: tuple[str, ...]
    db_url: str
    ssh_key: str


def _private_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private and not ip.is_loopback and not ip.is_unspecified


def _parse_hosts(spec: str) -> tuple[Host, ...]:
    """Format: name=user@address,name=user@address (at least three distinct hosts)."""
    hosts = []
    for item in filter(None, (p.strip() for p in spec.split(","))):
        if "=" not in item or "@" not in item:
            raise GuardError(f"host entry must be name=user@address: {item!r}")
        name, target = item.split("=", 1)
        user, address = target.split("@", 1)
        if not name.startswith(SSH_PREFIX.rstrip("-")) and not name.startswith(("core-", "etcd-")):
            raise GuardError(f"host name must start with core- or etcd-: {name!r}")
        if not _private_ip(address):
            raise GuardError(f"host {name} address must be a private IPv4 address: {address!r}")
        hosts.append(Host(name=name, address=address, ssh_user=user))
    names = [h.name for h in hosts]
    if len(hosts) < 3 or len(set(names)) != len(names):
        raise GuardError("at least three distinct hosts are required (core-a, core-b, etcd-c)")
    return tuple(hosts)


def validate(env: dict[str, str]) -> Config:
    if env.get("AIGOV_TEST_EXTERNAL_DESTRUCTIVE") != DESTRUCTIVE_TOKEN:
        raise GuardError("AIGOV_TEST_EXTERNAL_DESTRUCTIVE must equal the disposable-resources token")
    hosts = _parse_hosts(env.get("AIGOV_TEST_EXTERNAL_SSH_HOSTS", ""))
    urls = tuple(u.strip().rstrip("/") for u in env.get("AIGOV_TEST_EXTERNAL_HOSTS", "").split(",") if u.strip())
    if len(urls) < 2:
        raise GuardError("AIGOV_TEST_EXTERNAL_HOSTS must list at least two Core URLs")
    for url in urls:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not _private_ip(parsed.hostname):
            raise GuardError(f"Core URL must use a private IPv4 host: {url!r}")
    db_url = env.get("AIGOV_TEST_EXTERNAL_DB_URL", "")
    parsed = urlparse(db_url)
    if parsed.scheme not in ("postgresql", "postgres"):
        raise GuardError("AIGOV_TEST_EXTERNAL_DB_URL must be a postgresql:// URL")
    if not _private_ip(parsed.hostname or "") and not (parsed.hostname or "").endswith(".internal"):
        raise GuardError("the database must have a private address (no public endpoint)")
    if "test" not in parsed.path.lstrip("/"):
        raise GuardError("the database name must contain 'test' (disposable database only)")
    if "sslmode=require" not in (parsed.query or "") and "sslmode=verify" not in (parsed.query or ""):
        raise GuardError("the database connection must require TLS (sslmode=require or verify-full)")
    key = env.get("AIGOV_TEST_SSH_KEY", "")
    if not key or not os.path.isfile(key):
        raise GuardError("AIGOV_TEST_SSH_KEY must name an existing private key file (per-run key)")
    return Config(hosts=hosts, core_urls=urls, db_url=db_url, ssh_key=key)
