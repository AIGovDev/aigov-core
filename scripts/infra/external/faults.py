"""Fault injection on explicitly named disposable hosts. Every rule and unit is recorded so that heal() undoes exactly these."""
from __future__ import annotations

from dataclasses import dataclass, field

from guard import SSH_PREFIX
from transport import FIREWALL_MARK


@dataclass
class FaultLedger:
    rules: list[tuple[str, str]] = field(default_factory=list)   # (host, peer address)
    stopped: list[tuple[str, str]] = field(default_factory=list)  # (host, unit)


class Faults:
    def __init__(self, transport):
        self.t = transport
        self.ledger = FaultLedger()

    def partition(self, host: str, peer_addresses: list[str]) -> None:
        """Drop inbound traffic on `host` from each peer address. Recorded for heal()."""
        for peer in peer_addresses:
            self.t.run(host, ["sudo", "iptables", "-A", "INPUT", "-s", peer, "-m", "comment",
                              "--comment", FIREWALL_MARK, "-j", "DROP"])
            self.ledger.rules.append((host, peer))

    def heal(self) -> list[str]:
        """Remove every rule this object created. Returns the errors, never raises, so that teardown always runs."""
        errors = []
        for host, peer in reversed(self.ledger.rules):
            p = self.t.run(host, ["sudo", "iptables", "-D", "INPUT", "-s", peer, "-m", "comment",
                                  "--comment", FIREWALL_MARK, "-j", "DROP"])
            if p.returncode != 0:
                errors.append(f"heal failed for {host} from {peer}")
        self.ledger.rules.clear()
        return errors

    def stop_etcd(self, host: str, member: str) -> None:
        unit = f"{SSH_PREFIX}etcd-{member}.service"
        self.t.run(host, ["sudo", "systemctl", "stop", unit])
        self.ledger.stopped.append((host, unit))

    def start_etcd(self, host: str, member: str) -> None:
        unit = f"{SSH_PREFIX}etcd-{member}.service"
        self.t.run(host, ["sudo", "systemctl", "start", unit])
        if (host, unit) in self.ledger.stopped:
            self.ledger.stopped.remove((host, unit))

    def restart_all(self) -> list[str]:
        errors = []
        for host, unit in list(self.ledger.stopped):
            p = self.t.run(host, ["sudo", "systemctl", "start", unit])
            if p.returncode != 0:
                errors.append(f"restart failed for {unit} on {host}")
        self.ledger.stopped.clear()
        return errors
