"""Core IPv4 / CIDR arithmetic, implemented from scratch with bit math.

The standard-library ``ipaddress`` module is deliberately *not* used here:
every parse, mask, and range computation below is explicit integer/bit
arithmetic so the mechanics stay visible and auditable.

Design choices (documented behaviour, relied on by the tests):

* Dotted quads are strict: exactly four decimal octets, digits only,
  each 0-255, and **no leading zeros** (``010.0.0.1`` is rejected).
  Leading zeros are ambiguous in the wild (some parsers read them as
  octal), so rejecting them is the safe, unambiguous choice.
* A prefix length must be an integer in ``0..32``.
* Host bits: ``192.168.1.37/24`` is *accepted but normalised* to the
  network address ``192.168.1.0/24``; the original address and a
  ``host_bits_set`` flag are retained so callers can warn.  Pass
  ``strict=True`` to :func:`parse_network` to reject such input instead.
* ``address/netmask`` form (``192.168.1.0/255.255.255.0``) and a bare
  address (treated as a ``/32`` host route) are also accepted.
* Usable-host rules: ``/32`` -> 1 (host route), ``/31`` -> 2
  (RFC 3021 point-to-point link: no network/broadcast reservation),
  everything else -> ``2**(32-prefix) - 2`` (network + broadcast
  reserved).  Hence ``/30`` -> 2 and ``/24`` -> 254.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "Network",
    "parse_ipv4",
    "format_ipv4",
    "prefix_to_mask",
    "mask_to_prefix",
    "parse_network",
    "classify_address",
    "address_class",
    "split_network",
    "MAX_SPLIT_SUBNETS",
]

#: Refuse to materialise absurd splits (e.g. /0 -> /32 is 2**32 rows).
MAX_SPLIT_SUBNETS = 65_536

_UINT32 = 0xFFFF_FFFF


# --------------------------------------------------------------------------
# Address primitives
# --------------------------------------------------------------------------

def parse_ipv4(text: str) -> int:
    """Parse a strict dotted-quad string into a 32-bit integer.

    Raises:
        ValueError: on wrong part count, non-digits, leading zeros,
            or an octet outside 0-255.
    """
    if not isinstance(text, str):
        raise ValueError(f"IPv4 address must be a string, got {type(text).__name__}")
    text = text.strip()
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(f"invalid IPv4 address {text!r}: expected 4 octets")
    value = 0
    for part in parts:
        if not part or not part.isdigit():
            raise ValueError(f"invalid IPv4 address {text!r}: bad octet {part!r}")
        if len(part) > 1 and part.startswith("0"):
            raise ValueError(
                f"invalid IPv4 address {text!r}: leading zero in octet {part!r}"
            )
        octet = int(part)
        if octet > 255:
            raise ValueError(f"invalid IPv4 address {text!r}: octet {octet} > 255")
        value = (value << 8) | octet
    return value


def format_ipv4(value: int) -> str:
    """Format a 32-bit integer as a dotted quad."""
    if not isinstance(value, int) or not 0 <= value <= _UINT32:
        raise ValueError(f"IPv4 value out of range: {value!r}")
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def prefix_to_mask(prefix: int) -> int:
    """Netmask integer for a prefix length, e.g. /24 -> 0xFFFFFF00."""
    _validate_prefix(prefix)
    if prefix == 0:
        return 0
    return (_UINT32 << (32 - prefix)) & _UINT32


def mask_to_prefix(mask: int) -> int:
    """Prefix length for a netmask integer; mask must be contiguous.

    A valid mask is some number of 1-bits followed by 0-bits, i.e.
    ``~mask`` is of the form ``2**k - 1``.
    """
    if not isinstance(mask, int) or not 0 <= mask <= _UINT32:
        raise ValueError(f"netmask value out of range: {mask!r}")
    inverted = (~mask) & _UINT32
    if inverted & (inverted + 1):
        raise ValueError(f"netmask {format_ipv4(mask)} is not contiguous")
    return 32 - inverted.bit_length()


def _validate_prefix(prefix: int) -> None:
    if not isinstance(prefix, int) or isinstance(prefix, bool):
        raise ValueError(f"prefix must be an integer, got {prefix!r}")
    if not 0 <= prefix <= 32:
        raise ValueError(f"prefix length {prefix} out of range 0-32")


def _parse_prefix(text: str) -> int:
    text = text.strip()
    if not text or not text.isdigit():
        raise ValueError(f"invalid prefix length {text!r}")
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(f"invalid prefix length {text!r}: leading zero")
    prefix = int(text)
    _validate_prefix(prefix)
    return prefix


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------

# (network int, prefix, label, kind) checked in order; first match wins.
_SPECIAL_RANGES: list[tuple[int, int, str, str]] = [
    (0x00000000, 8, "software / 'this host' (0.0.0.0/8)", "reserved"),
    (0x0A000000, 8, "RFC 1918 (10.0.0.0/8)", "private"),
    (0x64400000, 10, "shared address space / CGNAT (100.64.0.0/10)", "shared"),
    (0x7F000000, 8, "loopback range 127.0.0.0/8", "loopback"),
    (0xA9FE0000, 16, "link-local range 169.254.0.0/16", "link-local"),
    (0xAC100000, 12, "RFC 1918 (172.16.0.0/12)", "private"),
    (0xC0000000, 24, "IETF protocol assignments (192.0.0.0/24)", "reserved"),
    (0xC0000200, 24, "documentation TEST-NET-1 (192.0.2.0/24)", "documentation"),
    (0xC0A80000, 16, "RFC 1918 (192.168.0.0/16)", "private"),
    (0xC6120000, 15, "benchmarking (198.18.0.0/15)", "reserved"),
    (0xC6336400, 24, "documentation TEST-NET-2 (198.51.100.0/24)", "documentation"),
    (0xCB007100, 24, "documentation TEST-NET-3 (203.0.113.0/24)", "documentation"),
    (0xE0000000, 4, "multicast range 224.0.0.0/4", "multicast"),
    (0xF0000000, 4, "reserved range 240.0.0.0/4", "reserved"),
]


def classify_address(value: int) -> tuple[str, str]:
    """Return ``(kind, label)`` for an address integer.

    ``kind`` is one of ``private``, ``loopback``, ``link-local``,
    ``multicast``, ``shared``, ``documentation``, ``reserved`` or
    ``public``.  Note 255.255.255.255 falls in 240.0.0.0/4 (reserved);
    it is additionally the limited-broadcast address.
    """
    if not 0 <= value <= _UINT32:
        raise ValueError(f"IPv4 value out of range: {value!r}")
    if value == _UINT32:
        return "reserved", "limited broadcast (255.255.255.255)"
    for network, prefix, label, kind in _SPECIAL_RANGES:
        if value & prefix_to_mask(prefix) == network:
            return kind, label
    return "public", "public / globally routable"


def address_class(value: int) -> str:
    """Classful class letter A-E from the leading bits of the first octet."""
    first = (value >> 24) & 0xFF
    if first < 128:
        return "A"
    if first < 192:
        return "B"
    if first < 224:
        return "C"
    if first < 240:
        return "D (multicast)"
    return "E (reserved)"


def _binary(value: int) -> str:
    """32-bit binary string grouped in octets: '11000000.10101000...'."""
    return ".".join(f"{(value >> shift) & 0xFF:08b}" for shift in (24, 16, 8, 0))


# --------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Network:
    """An IPv4 network: a normalised network address plus prefix length.

    ``address`` is always the network address (host bits zero).
    ``given_address``/``host_bits_set`` record what the user typed when
    it differed, so interfaces can flag the normalisation.
    """

    address: int
    prefix: int
    given_address: int | None = None

    def __post_init__(self) -> None:
        _validate_prefix(self.prefix)
        if not 0 <= self.address <= _UINT32:
            raise ValueError(f"network address out of range: {self.address!r}")
        if self.address & self.wildcard_mask_int:
            raise ValueError(
                f"{format_ipv4(self.address)}/{self.prefix} has host bits set; "
                "use parse_network() to normalise"
            )

    # -- masks ------------------------------------------------------------
    @property
    def netmask_int(self) -> int:
        return prefix_to_mask(self.prefix)

    @property
    def wildcard_mask_int(self) -> int:
        return (~self.netmask_int) & _UINT32

    @property
    def netmask(self) -> str:
        return format_ipv4(self.netmask_int)

    @property
    def wildcard_mask(self) -> str:
        return format_ipv4(self.wildcard_mask_int)

    # -- addresses ----------------------------------------------------------
    @property
    def network_address(self) -> str:
        return format_ipv4(self.address)

    @property
    def broadcast_int(self) -> int:
        return self.address | self.wildcard_mask_int

    @property
    def broadcast(self) -> str:
        return format_ipv4(self.broadcast_int)

    @property
    def host_bits_set(self) -> bool:
        return self.given_address is not None and self.given_address != self.address

    # -- sizes --------------------------------------------------------------
    @property
    def total_addresses(self) -> int:
        """2**(32-prefix); /0 is the whole 2**32 space."""
        return 1 << (32 - self.prefix)

    @property
    def usable_hosts(self) -> int:
        """Usable hosts: /32 -> 1, /31 -> 2 (RFC 3021), else total - 2."""
        if self.prefix == 32:
            return 1
        if self.prefix == 31:
            return 2
        return self.total_addresses - 2

    @property
    def first_usable_int(self) -> int:
        if self.prefix >= 31:  # /31: both ends usable; /32: the address itself
            return self.address
        return self.address + 1

    @property
    def last_usable_int(self) -> int:
        if self.prefix >= 31:
            return self.broadcast_int
        return self.broadcast_int - 1

    @property
    def first_usable(self) -> str:
        return format_ipv4(self.first_usable_int)

    @property
    def last_usable(self) -> str:
        return format_ipv4(self.last_usable_int)

    # -- classification -------------------------------------------------------
    @property
    def classification(self) -> tuple[str, str]:
        """(kind, label) of the network address; see classify_address."""
        return classify_address(self.address)

    @property
    def is_private(self) -> bool:
        return self.classification[0] == "private"

    @property
    def is_loopback(self) -> bool:
        return self.classification[0] == "loopback"

    @property
    def is_multicast(self) -> bool:
        return self.classification[0] == "multicast"

    @property
    def is_link_local(self) -> bool:
        return self.classification[0] == "link-local"

    @property
    def is_reserved(self) -> bool:
        return self.classification[0] in ("reserved", "documentation")

    @property
    def is_public(self) -> bool:
        return self.classification[0] == "public"

    # -- relations --------------------------------------------------------------
    def contains_ip(self, ip: int | str) -> bool:
        """True if the given address (int or dotted quad) is in this network."""
        value = parse_ipv4(ip) if isinstance(ip, str) else ip
        return self.address <= value <= self.broadcast_int

    def contains_network(self, other: "Network") -> bool:
        return (
            self.address <= other.address
            and other.broadcast_int <= self.broadcast_int
        )

    def is_subnet_of(self, other: "Network") -> bool:
        return other.contains_network(self)

    def overlaps(self, other: "Network") -> bool:
        return self.address <= other.broadcast_int and other.address <= self.broadcast_int

    def is_adjacent(self, other: "Network") -> bool:
        """True if the two ranges touch end-to-start without overlapping."""
        return (
            self.broadcast_int + 1 == other.address
            or other.broadcast_int + 1 == self.address
        )

    def parent(self) -> "Network | None":
        """The supernet one bit shorter, or None for /0."""
        if self.prefix == 0:
            return None
        new_prefix = self.prefix - 1
        return Network(self.address & prefix_to_mask(new_prefix), new_prefix)

    def sibling(self) -> "Network | None":
        """The other half of this network's parent, or None for /0."""
        if self.prefix == 0:
            return None
        flipped = self.address ^ (1 << (32 - self.prefix))
        return Network(flipped, self.prefix)

    # -- presentation -------------------------------------------------------------
    def binary(self) -> str:
        return _binary(self.address)

    def netmask_binary(self) -> str:
        return _binary(self.netmask_int)

    def __str__(self) -> str:
        return f"{self.network_address}/{self.prefix}"

    def __repr__(self) -> str:
        return f"Network({str(self)!r})"

    def to_dict(self) -> dict:
        kind, label = self.classification
        return {
            "cidr": str(self),
            "network": self.network_address,
            "broadcast": self.broadcast,
            "prefix": self.prefix,
            "netmask": self.netmask,
            "wildcard_mask": self.wildcard_mask,
            "first_usable": self.first_usable,
            "last_usable": self.last_usable,
            "total_addresses": self.total_addresses,
            "usable_hosts": self.usable_hosts,
            "classification": kind,
            "classification_detail": label,
            "address_class": address_class(self.address),
            "is_private": self.is_private,
            "host_bits_set": self.host_bits_set,
            "binary": self.binary(),
            "netmask_binary": self.netmask_binary(),
        }


def parse_network(text: str, *, strict: bool = False) -> Network:
    """Parse ``a.b.c.d/prefix``, ``a.b.c.d/netmask``, ``a.b.c.d netmask``
    or a bare ``a.b.c.d`` (a /32) into a normalised :class:`Network`.

    With ``strict=True``, input whose host bits are set is rejected
    instead of normalised.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"invalid network {text!r}")
    text = text.strip()

    # "address netmask" (space-separated) form.
    if "/" not in text and len(text.split()) == 2:
        addr_text, mask_text = text.split()
        address = parse_ipv4(addr_text)
        prefix = mask_to_prefix(parse_ipv4(mask_text))
        return _build(address, prefix, strict, text)

    if "/" in text:
        addr_text, _, suffix = text.partition("/")
        if "/" in suffix:
            raise ValueError(f"invalid network {text!r}: too many '/'")
        address = parse_ipv4(addr_text.strip())
        suffix = suffix.strip()
        if "." in suffix:  # dotted netmask form
            prefix = mask_to_prefix(parse_ipv4(suffix))
        else:
            prefix = _parse_prefix(suffix)
        return _build(address, prefix, strict, text)

    # Bare address -> host route.
    return _build(parse_ipv4(text), 32, strict, text)


def _build(address: int, prefix: int, strict: bool, original: str) -> Network:
    network = address & prefix_to_mask(prefix)
    if strict and network != address:
        raise ValueError(
            f"{original!r} has host bits set; network address is "
            f"{format_ipv4(network)}/{prefix}"
        )
    return Network(network, prefix, given_address=address)


# --------------------------------------------------------------------------
# Splitting
# --------------------------------------------------------------------------

def split_network(
    network: Network,
    *,
    count: int | None = None,
    new_prefix: int | None = None,
) -> list[Network]:
    """Split ``network`` into equal-size subnets.

    Exactly one of ``count`` / ``new_prefix`` must be given.  With
    ``count``, the number of subnets returned is the smallest power of
    two >= ``count`` (equal-size CIDR subnets only come in powers of
    two); asking for 3 yields 4 subnets.  Raises ValueError if the
    request does not fit inside ``network`` or would materialise more
    than :data:`MAX_SPLIT_SUBNETS` subnets.
    """
    if (count is None) == (new_prefix is None):
        raise ValueError("give exactly one of count= or new_prefix=")

    if new_prefix is not None:
        _validate_prefix(new_prefix)
        if new_prefix < network.prefix:
            raise ValueError(
                f"new prefix /{new_prefix} is shorter than {network}; "
                "that would be a supernet, not a split"
            )
        extra_bits = new_prefix - network.prefix
    else:
        assert count is not None
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise ValueError(f"subnet count must be a positive integer, got {count!r}")
        extra_bits = (count - 1).bit_length()  # ceil(log2(count))
        new_prefix = network.prefix + extra_bits
        if new_prefix > 32:
            raise ValueError(
                f"cannot split {network} into {count} subnets: "
                f"would need /{new_prefix}"
            )

    total = 1 << extra_bits
    if total > MAX_SPLIT_SUBNETS:
        raise ValueError(
            f"splitting {network} into {total} subnets exceeds the "
            f"{MAX_SPLIT_SUBNETS}-subnet materialisation limit"
        )
    size = 1 << (32 - new_prefix)
    return [
        Network(network.address + i * size, new_prefix) for i in range(total)
    ]
