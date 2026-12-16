"""Tests for VLSM allocation and route summarisation."""

import unittest

from subnet_forge.core import parse_network
from subnet_forge.summarize import aggregate, common_prefix
from subnet_forge.vlsm import Requirement, allocate_vlsm, block_for_hosts


def reqs(*pairs):
    return [Requirement(name, hosts) for name, hosts in pairs]


class TestBlockSizing(unittest.TestCase):
    def test_textbook_sizes(self):
        self.assertEqual(block_for_hosts(50), (64, 26))
        self.assertEqual(block_for_hosts(62), (64, 26))
        self.assertEqual(block_for_hosts(63), (128, 25))
        self.assertEqual(block_for_hosts(254), (256, 24))
        self.assertEqual(block_for_hosts(255), (512, 23))

    def test_small_requirements_default_to_slash30(self):
        self.assertEqual(block_for_hosts(1), (4, 30))
        self.assertEqual(block_for_hosts(2), (4, 30))

    def test_rfc3021_sizes(self):
        self.assertEqual(block_for_hosts(1, allow_rfc3021=True), (1, 32))
        self.assertEqual(block_for_hosts(2, allow_rfc3021=True), (2, 31))
        self.assertEqual(block_for_hosts(3, allow_rfc3021=True), (8, 29))


class TestVlsm(unittest.TestCase):
    def test_known_allocation(self):
        result = allocate_vlsm(
            parse_network("192.168.1.0/24"),
            reqs(("lan", 50), ("servers", 20), ("wan", 2)),
        )
        self.assertEqual(
            [(a.name, str(a.network)) for a in result.allocations],
            [("lan", "192.168.1.0/26"),
             ("servers", "192.168.1.64/27"),
             ("wan", "192.168.1.96/30")],
        )

    def test_largest_first_regardless_of_input_order(self):
        result = allocate_vlsm(
            parse_network("10.0.0.0/24"),
            reqs(("small", 2), ("big", 100), ("mid", 20)),
        )
        self.assertEqual([a.name for a in result.allocations],
                         ["big", "mid", "small"])
        self.assertEqual(str(result.allocations[0].network), "10.0.0.0/25")

    def test_allocations_aligned_non_overlapping_inside_base(self):
        base = parse_network("172.16.0.0/22")
        result = allocate_vlsm(base, reqs(
            ("a", 200), ("b", 100), ("c", 50), ("d", 25), ("e", 10), ("f", 2)))
        for alloc in result.allocations:
            self.assertEqual(alloc.network.address % alloc.network.total_addresses, 0)
            self.assertTrue(base.contains_network(alloc.network))
            self.assertGreaterEqual(alloc.usable_hosts, alloc.requested_hosts)
        for i, a in enumerate(result.allocations):
            for b in result.allocations[i + 1:]:
                self.assertFalse(a.network.overlaps(b.network))

    def test_waste_and_remainder_report(self):
        result = allocate_vlsm(
            parse_network("192.168.1.0/24"),
            reqs(("lan", 50), ("servers", 20), ("wan", 2)),
        )
        self.assertEqual([a.waste for a in result.allocations], [12, 10, 0])
        self.assertEqual(result.total_waste, 22)
        self.assertEqual(result.allocated_addresses, 64 + 32 + 4)
        self.assertEqual(result.unused_addresses, 256 - 100)
        self.assertEqual(result.remaining_range,
                         ("192.168.1.100", "192.168.1.255"))
        self.assertAlmostEqual(result.utilisation, 100 / 256)

    def test_exact_fit_leaves_no_remainder(self):
        result = allocate_vlsm(
            parse_network("10.0.0.0/25"), reqs(("a", 60), ("b", 60)))
        self.assertEqual(result.unused_addresses, 0)
        self.assertIsNone(result.remaining_range)

    def test_too_big_raises_clear_error(self):
        with self.assertRaises(ValueError) as ctx:
            allocate_vlsm(parse_network("192.168.1.0/24"),
                          reqs(("huge", 300)))
        self.assertIn("512", str(ctx.exception))
        with self.assertRaises(ValueError):
            allocate_vlsm(parse_network("192.168.1.0/24"),
                          reqs(("a", 200), ("b", 200)))

    def test_rfc3021_allocation(self):
        result = allocate_vlsm(
            parse_network("10.0.0.0/24"),
            reqs(("lan", 50), ("p2p", 2), ("host", 1)),
            allow_rfc3021=True,
        )
        self.assertEqual([str(a.network) for a in result.allocations],
                         ["10.0.0.0/26", "10.0.0.64/31", "10.0.0.66/32"])

    def test_invalid_requirements_rejected(self):
        base = parse_network("10.0.0.0/24")
        with self.assertRaises(ValueError):
            allocate_vlsm(base, [])
        with self.assertRaises(ValueError):
            allocate_vlsm(base, reqs(("a", 10), ("a", 5)))  # duplicate name
        with self.assertRaises(ValueError):
            Requirement("zero", 0)


class TestSummarize(unittest.TestCase):
    def nets(self, *cidrs):
        return [parse_network(c) for c in cidrs]

    def test_sibling_pair_merges(self):
        result = aggregate(self.nets("192.168.0.0/24", "192.168.1.0/24"))
        self.assertEqual([str(n) for n in result], ["192.168.0.0/23"])

    def test_four_siblings_merge_recursively(self):
        result = aggregate(self.nets(
            "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"))
        self.assertEqual([str(n) for n in result], ["10.0.0.0/22"])

    def test_non_siblings_do_not_merge(self):
        result = aggregate(self.nets("192.168.0.0/24", "192.168.2.0/24"))
        self.assertEqual([str(n) for n in result],
                         ["192.168.0.0/24", "192.168.2.0/24"])

    def test_contained_and_duplicate_networks_dropped(self):
        result = aggregate(self.nets(
            "10.0.0.0/16", "10.0.5.0/24", "10.0.5.0/24"))
        self.assertEqual([str(n) for n in result], ["10.0.0.0/16"])

    def test_partial_merge_keeps_exact_coverage(self):
        inputs = self.nets("192.168.0.0/24", "192.168.1.0/24",
                           "192.168.5.0/24")
        result = aggregate(inputs)
        self.assertEqual([str(n) for n in result],
                         ["192.168.0.0/23", "192.168.5.0/24"])
        self.assertEqual(sum(n.total_addresses for n in result),
                         sum(n.total_addresses for n in inputs))

    def test_common_prefix_supernet(self):
        self.assertEqual(
            str(common_prefix(self.nets("192.168.0.0/24", "192.168.2.0/24"))),
            "192.168.0.0/22")
        self.assertEqual(
            str(common_prefix(self.nets("10.0.0.0/24", "10.0.1.0/24"))),
            "10.0.0.0/23")
        self.assertEqual(
            str(common_prefix(self.nets("192.168.1.0/24"))),
            "192.168.1.0/24")

    def test_common_prefix_covers_all_inputs(self):
        inputs = self.nets("172.16.3.0/24", "172.16.9.128/25", "172.20.0.0/24")
        supernet = common_prefix(inputs)
        for net in inputs:
            self.assertTrue(supernet.contains_network(net))

    def test_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            aggregate([])
        with self.assertRaises(ValueError):
            common_prefix([])


if __name__ == "__main__":
    unittest.main()
