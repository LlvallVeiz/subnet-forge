"""Command-line interface: ``python3 -m subnet_forge <command> ...``.

Subcommands: ``info``, ``split``, ``vlsm``, ``summarize``, ``check``.
Every command accepts ``--json`` for machine-readable output.
Invalid input exits nonzero (2) with the reason on stderr.
"""

from __future__ import annotations

import argparse
import json
import sys

from .core import Network, parse_network, split_network
from .summarize import aggregate, common_prefix
from .vlsm import Requirement, allocate_vlsm

__all__ = ["main", "build_parser"]


def _table(rows: list[tuple[str, str]]) -> str:
    width = max(len(label) for label, _ in rows)
    return "\n".join(f"{label:<{width}}  {value}" for label, value in rows)


def _warn_host_bits(network: Network) -> None:
    if network.host_bits_set:
        print(
            f"note: host bits were set; normalised to {network}",
            file=sys.stderr,
        )


# --------------------------------------------------------------------------
# Subcommand handlers (each returns an exit code)
# --------------------------------------------------------------------------

def _cmd_info(args: argparse.Namespace) -> int:
    network = parse_network(args.network)
    _warn_host_bits(network)
    if args.json:
        print(json.dumps(network.to_dict(), indent=2))
        return 0
    kind, label = network.classification
    info = network.to_dict()
    print(_table([
        ("CIDR", str(network)),
        ("Network", network.network_address),
        ("Broadcast", network.broadcast),
        ("Netmask", f"{network.netmask}  (/{network.prefix})"),
        ("Wildcard mask", network.wildcard_mask),
        ("First usable", network.first_usable),
        ("Last usable", network.last_usable),
        ("Total addresses", f"{network.total_addresses:,}"),
        ("Usable hosts", f"{network.usable_hosts:,}"),
        ("Classification", f"{kind} -- {label}"),
        ("Address class", info["address_class"]),
        ("Binary (network)", network.binary()),
        ("Binary (netmask)", network.netmask_binary()),
    ]))
    return 0


def _cmd_split(args: argparse.Namespace) -> int:
    network = parse_network(args.network)
    _warn_host_bits(network)
    subnets = split_network(network, count=args.count, new_prefix=args.prefix)
    if args.json:
        print(json.dumps({
            "base": str(network),
            "subnets": [s.to_dict() for s in subnets],
        }, indent=2))
        return 0
    print(f"{network} -> {len(subnets)} subnet(s) of /{subnets[0].prefix}")
    for subnet in subnets:
        print(
            f"  {str(subnet):<18} usable {subnet.first_usable} - "
            f"{subnet.last_usable}  ({subnet.usable_hosts:,} hosts)"
        )
    return 0


def _parse_requirement(text: str, index: int) -> Requirement:
    """'name:hosts' or a bare 'hosts' (auto-named subnet-N)."""
    if ":" in text:
        name, _, hosts = text.partition(":")
        name = name.strip()
        if not name:
            raise ValueError(f"requirement {text!r}: empty name")
    else:
        name, hosts = f"subnet-{index}", text
    hosts = hosts.strip()
    if not hosts.isdigit():
        raise ValueError(
            f"requirement {text!r}: host count must be a positive integer"
        )
    return Requirement(name=name, hosts=int(hosts))


def _cmd_vlsm(args: argparse.Namespace) -> int:
    base = parse_network(args.base)
    _warn_host_bits(base)
    requirements = [
        _parse_requirement(text, i + 1) for i, text in enumerate(args.requirements)
    ]
    result = allocate_vlsm(base, requirements, allow_rfc3021=args.rfc3021)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    print(f"VLSM allocation in {base} (largest first)")
    header = (
        f"  {'name':<16} {'need':>6}  {'CIDR':<18} {'usable range':<31} "
        f"{'usable':>7} {'waste':>6}"
    )
    print(header)
    print("  " + "-" * (len(header) - 2))
    for alloc in result.allocations:
        net = alloc.network
        print(
            f"  {alloc.name:<16} {alloc.requested_hosts:>6,}  {str(net):<18} "
            f"{net.first_usable + ' - ' + net.last_usable:<31} "
            f"{alloc.usable_hosts:>7,} {alloc.waste:>6,}"
        )
    print(_table([
        ("Allocated addresses", f"{result.allocated_addresses:,} of {base.total_addresses:,}"),
        ("Unused addresses", f"{result.unused_addresses:,}"),
        ("Total waste (usable)", f"{result.total_waste:,}"),
        ("Utilisation", f"{result.utilisation:.1%}"),
    ]))
    if result.remaining_range:
        first, last = result.remaining_range
        print(f"Remaining range     {first} - {last}")
    return 0


def _cmd_summarize(args: argparse.Namespace) -> int:
    networks = [parse_network(text) for text in args.networks]
    for network in networks:
        _warn_host_bits(network)
    exact = aggregate(networks)
    common = common_prefix(networks)
    if args.json:
        print(json.dumps({
            "input": [str(n) for n in networks],
            "exact": [str(n) for n in exact],
            "common_prefix": str(common),
        }, indent=2))
        return 0
    if args.common:
        print(f"Common-prefix supernet: {common} "
              f"({common.total_addresses:,} addresses; may cover space "
              "outside the input)")
        return 0
    print(f"Exact summary ({len(exact)} route(s)):")
    for network in exact:
        print(f"  {network}")
    print(f"Single common-prefix supernet: {common}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    first = parse_network(args.first)
    second = parse_network(args.second)
    _warn_host_bits(first)
    _warn_host_bits(second)
    report = {
        "first": str(first),
        "second": str(second),
        "overlap": first.overlaps(second),
        "first_contains_second": first.contains_network(second),
        "second_contains_first": second.contains_network(first),
        "adjacent": first.is_adjacent(second),
        "identical": (first.address, first.prefix) == (second.address, second.prefix),
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(_table([
        ("First", str(first)),
        ("Second", str(second)),
        ("Identical", str(report["identical"]).lower()),
        ("Overlap", str(report["overlap"]).lower()),
        ("First contains second", str(report["first_contains_second"]).lower()),
        ("Second contains first", str(report["second_contains_first"]).lower()),
        ("Adjacent", str(report["adjacent"]).lower()),
    ]))
    return 0


# --------------------------------------------------------------------------
# Parser / entry point
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="subnet-forge",
        description="IPv4 subnet toolkit: CIDR info, splitting, VLSM "
                    "allocation, route summarisation, overlap checks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("info", help="describe one network")
    p.add_argument("network", help="CIDR, e.g. 192.168.1.0/24 "
                                   "(or 192.168.1.0/255.255.255.0, or a bare IP)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=_cmd_info)

    p = sub.add_parser("split", help="split a network into equal subnets")
    p.add_argument("network", help="base CIDR")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--count", type=int, help="number of subnets wanted "
                                                 "(rounded up to a power of two)")
    group.add_argument("--prefix", type=int, help="new prefix length")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=_cmd_split)

    p = sub.add_parser("vlsm", help="allocate right-sized subnets (largest first)")
    p.add_argument("base", help="base CIDR to allocate from")
    p.add_argument("requirements", nargs="+",
                   help="host counts, optionally named: 'lan:50' 'wan:2' or '50' '2'")
    p.add_argument("--rfc3021", action="store_true",
                   help="allow /31 for 2 hosts and /32 for 1 host "
                        "(point-to-point / host routes)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=_cmd_vlsm)

    p = sub.add_parser("summarize", help="aggregate CIDRs into fewer routes")
    p.add_argument("networks", nargs="+", help="CIDRs to summarise")
    p.add_argument("--common", action="store_true",
                   help="print only the single common-prefix supernet")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=_cmd_summarize)

    p = sub.add_parser("check", help="overlap / containment / adjacency of two networks")
    p.add_argument("first", help="first CIDR (a bare IP is a /32)")
    p.add_argument("second", help="second CIDR (a bare IP is a /32)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=_cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
