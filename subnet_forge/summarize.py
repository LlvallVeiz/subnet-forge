"""Route summarisation / supernetting.

Two different questions, both answered:

* :func:`aggregate` -- the *exact* minimal set of CIDRs covering
  precisely the input addresses (no more, no less).  Contained
  networks are dropped, then sibling pairs (same prefix, same parent)
  are merged into their parent repeatedly until no pair merges.
  E.g. 192.168.0.0/24 + 192.168.1.0/24 -> 192.168.0.0/23, while
  192.168.0.0/24 + 192.168.2.0/24 stay separate (not siblings).

* :func:`common_prefix` -- the single smallest supernet covering all
  inputs, found from the common leading bits of the lowest network
  address and the highest broadcast address.  This one *may* cover
  addresses that were not in the input (that is the point of a
  summary route, and also its hazard), so prefer :func:`aggregate`
  when exactness matters.
"""

from __future__ import annotations

from .core import Network, prefix_to_mask

__all__ = ["aggregate", "common_prefix"]


def aggregate(networks: list[Network]) -> list[Network]:
    """Minimal exact covering set for ``networks``, sorted by address."""
    if not networks:
        raise ValueError("at least one network is needed")

    # Drop duplicates and anything contained in another input.
    unique = {(n.address, n.prefix): n for n in networks}
    nets = [
        n
        for n in unique.values()
        if not any(
            other is not n and other.contains_network(n) and other.prefix < n.prefix
            for other in unique.values()
        )
    ]

    # Merge sibling pairs until a fixed point is reached.
    changed = True
    while changed:
        changed = False
        by_key = {(n.address, n.prefix): n for n in nets}
        merged: list[Network] = []
        consumed: set[tuple[int, int]] = set()
        for net in nets:
            key = (net.address, net.prefix)
            if key in consumed:
                continue
            sibling = net.sibling()
            parent = net.parent()
            if (
                sibling is not None
                and parent is not None
                and (sibling.address, sibling.prefix) in by_key
            ):
                merged.append(parent)
                consumed.add(key)
                consumed.add((sibling.address, sibling.prefix))
                changed = True
            else:
                merged.append(net)
                consumed.add(key)
        nets = merged

    return sorted(nets, key=lambda n: (n.address, n.prefix))


def common_prefix(networks: list[Network]) -> Network:
    """Smallest single supernet covering every input network.

    The prefix length is the number of leading bits shared by the
    lowest address and the highest broadcast address; the network
    address is that lowest address masked to the prefix.
    """
    if not networks:
        raise ValueError("at least one network is needed")
    low = min(n.address for n in networks)
    high = max(n.broadcast_int for n in networks)
    differing = low ^ high
    # Leading bits that agree = 32 - position of the highest differing bit.
    prefix = 32 - differing.bit_length()
    return Network(low & prefix_to_mask(prefix), prefix)
