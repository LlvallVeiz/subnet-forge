# subnet-forge

An IPv4 subnet toolkit written from scratch in pure Python (standard
library only). All parsing, masking, and range arithmetic is explicit
integer/bit math in the core — the `ipaddress` module is deliberately
not used there (it appears only in the tests, as an independent oracle).

It answers the five questions that come up whenever you design or audit
an IPv4 addressing plan:

| Command | Question it answers |
|---|---|
| `info` | What is this network — broadcast, usable range, size, classification? |
| `split` | How do I cut this network into N equal subnets? |
| `vlsm` | Given host counts per segment, which subnet does each segment get? |
| `summarize` | Which fewer routes cover exactly these networks (route aggregation)? |
| `check` | Do these two networks overlap / contain each other / sit adjacent? |

## Concepts and formulas

An IPv4 address is a 32-bit integer. A CIDR prefix `/p` fixes the top
`p` bits as the network part; the remaining `32 - p` bits are host bits.

```
netmask          = top p bits set            (/24 -> 255.255.255.0)
wildcard mask    = bitwise NOT of netmask    (/24 -> 0.0.0.255)
network address  = address AND netmask
broadcast        = network OR wildcard mask
total addresses  = 2^(32 - p)
```

Usable hosts reserve the network and broadcast addresses — with two
standard exceptions:

| Prefix | Total | Usable | Why |
|---|---|---|---|
| `/24` | 256 | 254 | network + broadcast reserved |
| `/30` | 4 | 2 | smallest classic LAN / point-to-point block |
| `/31` | 2 | **2** | RFC 3021 point-to-point: no network/broadcast reservation |
| `/32` | 1 | **1** | host route — the address itself |
| `/0` | 4,294,967,296 | 4,294,967,294 | the whole IPv4 space |

So `usable = 1` for `/32`, `2` for `/31`, and `2^(32-p) - 2` otherwise.
First/last usable follow the same rule (`/31` and `/32` use the range
ends themselves).

**VLSM** (variable length subnet masking) sizes each segment to the
smallest power-of-two block whose usable count covers its requirement,
then allocates **largest first** from the base network address.
Descending power-of-two blocks from an aligned base keep every block
start aligned to its own size, with no gaps and no overlaps. By default
the textbook LAN rule applies (2 hosts → `/30`); `--rfc3021` switches
1-host and 2-host requirements to `/32` and `/31` for host routes and
point-to-point links.

**Summarisation** comes in two flavours, and the tool shows both:

- *Exact aggregation* — drop contained networks, then repeatedly merge
  sibling pairs (same prefix, same parent) into their parent. The
  result covers precisely the input addresses, nothing more:
  `192.168.0.0/24 + 192.168.1.0/24 -> 192.168.0.0/23`, while
  `192.168.0.0/24 + 192.168.2.0/24` stay separate (not siblings).
- *Common-prefix supernet* — the single smallest network covering all
  inputs, from the common leading bits of the lowest and highest
  addresses. One route, but it may also cover space you don't own.

**Parsing choices** (strict, documented): dotted quads must have
exactly four decimal octets 0–255 with **no leading zeros**
(`010.0.0.1` is rejected — leading zeros are read as octal by some
parsers, so they are ambiguous). Prefixes must be 0–32. Input with host
bits set (`192.168.1.37/24`) is normalised to the network address with
a note on stderr (the library can reject it instead with
`strict=True`). `192.168.1.0/255.255.255.0`, `192.168.1.0 255.255.255.0`,
and a bare IP (a `/32`) are also accepted; non-contiguous netmasks are
rejected.

Classification covers RFC 1918 private space, loopback, link-local,
CGNAT shared space (100.64.0.0/10), multicast, documentation
(TEST-NET) ranges, benchmarking, and reserved space, plus the classful
A–E letter.

## Install / run

No dependencies; Python 3.10+ (developed on 3.12). Clone and run from
the repo root:

```bash
python3 -m subnet_forge --help
python3 -m subnet_forge info 192.168.1.0/24
```

Every subcommand accepts `--json` for machine-readable output.
Invalid input exits with status 2 and the reason on stderr.

## Examples (actual output)

```console
$ python3 -m subnet_forge info 192.168.1.0/24
CIDR              192.168.1.0/24
Network           192.168.1.0
Broadcast         192.168.1.255
Netmask           255.255.255.0  (/24)
Wildcard mask     0.0.0.255
First usable      192.168.1.1
Last usable       192.168.1.254
Total addresses   256
Usable hosts      254
Classification    private -- RFC 1918 (192.168.0.0/16)
Address class     C
Binary (network)  11000000.10101000.00000001.00000000
Binary (netmask)  11111111.11111111.11111111.00000000
```

```console
$ python3 -m subnet_forge vlsm 192.168.1.0/24 lan:50 servers:20 wan:2
VLSM allocation in 192.168.1.0/24 (largest first)
  name               need  CIDR               usable range                     usable  waste
  ------------------------------------------------------------------------------------------
  lan                  50  192.168.1.0/26     192.168.1.1 - 192.168.1.62           62     12
  servers              20  192.168.1.64/27    192.168.1.65 - 192.168.1.94          30     10
  wan                   2  192.168.1.96/30    192.168.1.97 - 192.168.1.98           2      0
Allocated addresses   100 of 256
Unused addresses      156
Total waste (usable)  22
Utilisation           39.1%
Remaining range       192.168.1.100 - 192.168.1.255
```

```console
$ python3 -m subnet_forge split 192.168.1.0/24 --count 4
192.168.1.0/24 -> 4 subnet(s) of /26
  192.168.1.0/26     usable 192.168.1.1 - 192.168.1.62  (62 hosts)
  192.168.1.64/26    usable 192.168.1.65 - 192.168.1.126  (62 hosts)
  192.168.1.128/26   usable 192.168.1.129 - 192.168.1.190  (62 hosts)
  192.168.1.192/26   usable 192.168.1.193 - 192.168.1.254  (62 hosts)

$ python3 -m subnet_forge summarize 192.168.0.0/24 192.168.1.0/24 192.168.5.0/24
Exact summary (2 route(s)):
  192.168.0.0/23
  192.168.5.0/24
Single common-prefix supernet: 192.168.0.0/21

$ python3 -m subnet_forge check 10.0.0.0/16 10.0.5.0/24
First                  10.0.0.0/16
Second                 10.0.5.0/24
Identical              false
Overlap                true
First contains second  true
Second contains first  false
Adjacent               false
```

As a library:

```python
from subnet_forge import parse_network, allocate_vlsm, Requirement, aggregate

net = parse_network("192.168.1.37/24")     # normalised, net.host_bits_set is True
print(net, net.broadcast, net.usable_hosts)  # 192.168.1.0/24 192.168.1.255 254

plan = allocate_vlsm(parse_network("10.0.0.0/24"),
                     [Requirement("lan", 50), Requirement("wan", 2)])
for alloc in plan.allocations:
    print(alloc.name, alloc.network, "waste", alloc.waste)

print([str(n) for n in aggregate([parse_network("10.0.0.0/24"),
                                  parse_network("10.0.1.0/24")])])
# ['10.0.0.0/23']
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

61 tests: known CIDR cases (`/0`, `/16`, `/24`, `/30`, `/31`, `/32`),
netmask/wildcard round-trips for all 33 prefix lengths, classification
boundaries, invalid-input rejection, split tiling/non-overlap, VLSM
alignment + ordering + waste + too-big errors, summarisation (sibling,
recursive, non-sibling, contained), overlap/containment/adjacency, and
CLI smoke tests including JSON output and nonzero exit codes. Core
results are cross-checked against the stdlib `ipaddress` module as an
oracle in the tests only.

## Layout

```
subnet_forge/
  core.py       parsing, Network type, classification, relations, splitting
  vlsm.py       largest-first VLSM allocator + waste/remainder report
  summarize.py  exact aggregation + common-prefix supernet
  cli.py        argparse CLI (info / split / vlsm / summarize / check)
  __main__.py   python3 -m subnet_forge
tests/
  test_core.py             parsing, info, classification, relations, split
  test_vlsm_summarize.py   VLSM + summarisation
  test_cli.py              subprocess CLI smoke tests
```

## Limitations

- **IPv4 only** — no IPv6 (the bit-math approach would generalise, but
  parsing/classification rules differ enough to deserve their own pass).
- `split` materialises the subnet list and refuses more than 65,536
  subnets (e.g. `/0` → `/32`) instead of exhausting memory.
- VLSM allocates one contiguous plan from the base address; it does not
  search for placements inside a fragmented, partially used base.
- Classification is by the network address; a supernet spanning both
  private and public space is labelled by its first address.
