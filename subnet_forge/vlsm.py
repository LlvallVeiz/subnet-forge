"""Variable Length Subnet Mask (VLSM) allocation.

Given a base network and a list of host-count requirements, allocate
one right-sized subnet per requirement:

* requirements are served **largest first** (the standard VLSM rule --
  it keeps every block naturally aligned and avoids fragmentation);
* each block is the smallest power-of-two size whose usable-host count
  covers the requirement;
* blocks are laid out consecutively from the base network address, so
  each starts exactly where the previous ended and -- because sizes
  descend in powers of two from an aligned base -- every block start
  is aligned to its own block size;
* the result reports waste per subnet (usable hosts allocated beyond
  the requirement) and the unallocated remainder of the base.

Sizing convention: by default the textbook LAN rule applies -- usable
= block size - 2 (network + broadcast reserved), so 2 hosts need a /30
and even 1 host gets a /30.  With ``allow_rfc3021=True``, 1 host gets
a /32 and 2 hosts a /31 (RFC 3021 point-to-point), which is correct
for host routes / p2p links but not for ordinary LAN segments.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .core import Network, format_ipv4

__all__ = ["Requirement", "Allocation", "VlsmResult", "allocate_vlsm", "block_for_hosts"]


@dataclass(frozen=True)
class Requirement:
    """One subnet request: a name and how many usable hosts it needs."""

    name: str
    hosts: int

    def __post_init__(self) -> None:
        if not isinstance(self.hosts, int) or isinstance(self.hosts, bool):
            raise ValueError(f"host count for {self.name!r} must be an integer")
        if self.hosts < 1:
            raise ValueError(
                f"host count for {self.name!r} must be >= 1, got {self.hosts}"
            )


@dataclass(frozen=True)
class Allocation:
    """A requirement matched to its allocated subnet."""

    name: str
    requested_hosts: int
    network: Network

    @property
    def usable_hosts(self) -> int:
        return self.network.usable_hosts

    @property
    def waste(self) -> int:
        """Usable hosts allocated beyond the requirement."""
        return self.usable_hosts - self.requested_hosts

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "requested_hosts": self.requested_hosts,
            "cidr": str(self.network),
            "network": self.network.network_address,
            "broadcast": self.network.broadcast,
            "prefix": self.network.prefix,
            "netmask": self.network.netmask,
            "first_usable": self.network.first_usable,
            "last_usable": self.network.last_usable,
            "total_addresses": self.network.total_addresses,
            "usable_hosts": self.usable_hosts,
            "waste": self.waste,
        }


@dataclass(frozen=True)
class VlsmResult:
    """Outcome of a VLSM allocation, in allocation (largest-first) order."""

    base: Network
    allocations: list[Allocation] = field(default_factory=list)

    @property
    def allocated_addresses(self) -> int:
        return sum(a.network.total_addresses for a in self.allocations)

    @property
    def unused_addresses(self) -> int:
        """Addresses of the base left unallocated (the tail remainder)."""
        return self.base.total_addresses - self.allocated_addresses

    @property
    def total_waste(self) -> int:
        """Sum of per-subnet usable-host waste (excludes the remainder)."""
        return sum(a.waste for a in self.allocations)

    @property
    def utilisation(self) -> float:
        """Fraction of the base covered by allocated blocks, 0.0-1.0."""
        return self.allocated_addresses / self.base.total_addresses

    @property
    def remaining_range(self) -> tuple[str, str] | None:
        """(first, last) unallocated address, or None if base is full."""
        if self.unused_addresses == 0:
            return None
        start = self.base.address + self.allocated_addresses
        return format_ipv4(start), format_ipv4(self.base.broadcast_int)

    def to_dict(self) -> dict:
        remaining = self.remaining_range
        return {
            "base": str(self.base),
            "allocations": [a.to_dict() for a in self.allocations],
            "allocated_addresses": self.allocated_addresses,
            "unused_addresses": self.unused_addresses,
            "total_waste": self.total_waste,
            "utilisation": round(self.utilisation, 6),
            "remaining_range": list(remaining) if remaining else None,
        }


def block_for_hosts(hosts: int, *, allow_rfc3021: bool = False) -> tuple[int, int]:
    """Return ``(block_size, prefix)``: smallest block fitting ``hosts``.

    >>> block_for_hosts(50)
    (64, 26)
    >>> block_for_hosts(2)
    (4, 30)
    >>> block_for_hosts(2, allow_rfc3021=True)
    (2, 31)
    """
    if hosts < 1:
        raise ValueError(f"host count must be >= 1, got {hosts}")
    if allow_rfc3021 and hosts == 1:
        return 1, 32
    if allow_rfc3021 and hosts == 2:
        return 2, 31
    # Need size - 2 >= hosts, size a power of two, at least 4 (/30).
    size = 4
    while size - 2 < hosts:
        size <<= 1
        if size > (1 << 32):
            raise ValueError(f"{hosts} hosts do not fit in the IPv4 space")
    return size, 32 - (size.bit_length() - 1)


def allocate_vlsm(
    base: Network,
    requirements: list[Requirement],
    *,
    allow_rfc3021: bool = False,
) -> VlsmResult:
    """Allocate subnets for ``requirements`` inside ``base``, largest first.

    Raises:
        ValueError: empty requirement list, duplicate names, or the
            requirements do not fit in ``base`` (message states how
            many addresses were needed vs available).
    """
    if not requirements:
        raise ValueError("at least one requirement is needed")
    names = [r.name for r in requirements]
    if len(set(names)) != len(names):
        raise ValueError(f"duplicate requirement names: {names}")

    # Largest block first; ties keep the caller's order (stable sort).
    planned = sorted(
        ((block_for_hosts(r.hosts, allow_rfc3021=allow_rfc3021), r) for r in requirements),
        key=lambda item: -item[0][0],
    )
    needed = sum(size for (size, _prefix), _req in planned)
    if needed > base.total_addresses:
        raise ValueError(
            f"requirements need {needed} addresses but {base} provides "
            f"only {base.total_addresses}; use a larger base network"
        )

    allocations: list[Allocation] = []
    cursor = base.address
    for (size, prefix), req in planned:
        # Alignment invariant: cursor is a multiple of size.  The base
        # address is aligned to the base size (>= every block), and
        # descending power-of-two blocks preserve alignment.
        assert cursor % size == 0, f"misaligned block at {format_ipv4(cursor)}"
        allocations.append(
            Allocation(req.name, req.hosts, Network(cursor, prefix))
        )
        cursor += size
    return VlsmResult(base=base, allocations=allocations)
