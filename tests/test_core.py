"""Tests for parsing, network info, classification, relations, splitting."""

import ipaddress  # test-only oracle; core logic must not import it
import unittest

from subnet_forge.core import (
    classify_address,
    format_ipv4,
    mask_to_prefix,
    parse_ipv4,
    parse_network,
    prefix_to_mask,
    split_network,
)


class TestParsing(unittest.TestCase):
    def test_parse_and_format_round_trip(self):
        self.assertEqual(parse_ipv4("192.168.1.1"), 0xC0A80101)
        self.assertEqual(format_ipv4(0xC0A80101), "192.168.1.1")
        self.assertEqual(format_ipv4(0), "0.0.0.0")
        self.assertEqual(format_ipv4(0xFFFFFFFF), "255.255.255.255")

    def test_rejects_bad_octet_over_255(self):
        with self.assertRaises(ValueError):
            parse_ipv4("192.168.1.256")

    def test_rejects_wrong_part_count(self):
        for bad in ("192.168.1", "192.168.1.1.1", "", "192.168..1"):
            with self.assertRaises(ValueError, msg=bad):
                parse_ipv4(bad)

    def test_rejects_leading_zeros_and_garbage(self):
        for bad in ("010.0.0.1", "192.168.01.1", "a.b.c.d", "192.168.1.-1",
                    "192.168.1.+1", "192.168.1.1x"):
            with self.assertRaises(ValueError, msg=bad):
                parse_ipv4(bad)

    def test_zero_octet_is_not_a_leading_zero(self):
        self.assertEqual(parse_ipv4("10.0.0.1"), 0x0A000001)

    def test_rejects_prefix_out_of_range(self):
        for bad in ("192.168.1.0/33", "192.168.1.0/-1", "192.168.1.0/abc",
                    "192.168.1.0/", "192.168.1.0/24/1"):
            with self.assertRaises(ValueError, msg=bad):
                parse_network(bad)

    def test_host_bits_normalised_and_flagged(self):
        net = parse_network("192.168.1.37/24")
        self.assertEqual(str(net), "192.168.1.0/24")
        self.assertTrue(net.host_bits_set)

    def test_host_bits_rejected_when_strict(self):
        with self.assertRaises(ValueError):
            parse_network("192.168.1.37/24", strict=True)
        self.assertEqual(str(parse_network("192.168.1.0/24", strict=True)),
                         "192.168.1.0/24")

    def test_netmask_forms(self):
        self.assertEqual(str(parse_network("192.168.1.0/255.255.255.0")),
                         "192.168.1.0/24")
        self.assertEqual(str(parse_network("192.168.1.0 255.255.255.128")),
                         "192.168.1.0/25")

    def test_noncontiguous_netmask_rejected(self):
        with self.assertRaises(ValueError):
            parse_network("192.168.1.0/255.255.0.255")
        with self.assertRaises(ValueError):
            mask_to_prefix(parse_ipv4("255.0.255.0"))

    def test_bare_address_is_host_route(self):
        net = parse_network("8.8.8.8")
        self.assertEqual((str(net), net.usable_hosts), ("8.8.8.8/32", 1))

    def test_mask_prefix_round_trip_all_lengths(self):
        for prefix in range(33):
            self.assertEqual(mask_to_prefix(prefix_to_mask(prefix)), prefix)


class TestNetworkInfo(unittest.TestCase):
    def test_slash24(self):
        net = parse_network("192.168.1.0/24")
        self.assertEqual(net.broadcast, "192.168.1.255")
        self.assertEqual(net.netmask, "255.255.255.0")
        self.assertEqual(net.wildcard_mask, "0.0.0.255")
        self.assertEqual(net.first_usable, "192.168.1.1")
        self.assertEqual(net.last_usable, "192.168.1.254")
        self.assertEqual((net.total_addresses, net.usable_hosts), (256, 254))

    def test_slash16(self):
        net = parse_network("172.16.0.0/16")
        self.assertEqual(net.broadcast, "172.16.255.255")
        self.assertEqual(net.netmask, "255.255.0.0")
        self.assertEqual(net.wildcard_mask, "0.0.255.255")
        self.assertEqual((net.total_addresses, net.usable_hosts), (65536, 65534))

    def test_slash30(self):
        net = parse_network("10.0.0.0/30")
        self.assertEqual((net.total_addresses, net.usable_hosts), (4, 2))
        self.assertEqual((net.first_usable, net.last_usable),
                         ("10.0.0.1", "10.0.0.2"))
        self.assertEqual(net.broadcast, "10.0.0.3")

    def test_slash31_rfc3021(self):
        net = parse_network("10.0.0.0/31")
        self.assertEqual((net.total_addresses, net.usable_hosts), (2, 2))
        self.assertEqual((net.first_usable, net.last_usable),
                         ("10.0.0.0", "10.0.0.1"))

    def test_slash32(self):
        net = parse_network("10.0.0.7/32")
        self.assertEqual((net.total_addresses, net.usable_hosts), (1, 1))
        self.assertEqual(net.network_address, net.broadcast)
        self.assertEqual(net.first_usable, "10.0.0.7")
        self.assertEqual(net.last_usable, "10.0.0.7")

    def test_slash0_whole_space(self):
        net = parse_network("0.0.0.0/0")
        self.assertEqual(net.total_addresses, 2 ** 32)
        self.assertEqual(net.usable_hosts, 2 ** 32 - 2)
        self.assertEqual(net.broadcast, "255.255.255.255")
        self.assertEqual(net.netmask, "0.0.0.0")
        self.assertEqual(net.wildcard_mask, "255.255.255.255")

    def test_binary_representation(self):
        net = parse_network("192.168.1.0/24")
        self.assertEqual(net.binary(), "11000000.10101000.00000001.00000000")
        self.assertEqual(net.netmask_binary(),
                         "11111111.11111111.11111111.00000000")

    def test_matches_ipaddress_oracle(self):
        for cidr in ("192.168.1.0/24", "10.20.30.0/23", "172.16.5.128/25",
                     "8.8.8.0/29", "203.0.113.0/28"):
            mine = parse_network(cidr)
            oracle = ipaddress.ip_network(cidr)
            self.assertEqual(mine.network_address, str(oracle.network_address))
            self.assertEqual(mine.broadcast, str(oracle.broadcast_address))
            self.assertEqual(mine.netmask, str(oracle.netmask))
            self.assertEqual(mine.total_addresses, oracle.num_addresses)


class TestClassification(unittest.TestCase):
    def kind(self, ip):
        return classify_address(parse_ipv4(ip))[0]

    def test_private_rfc1918(self):
        for ip in ("10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.0.1"):
            self.assertEqual(self.kind(ip), "private", ip)
        self.assertTrue(parse_network("192.168.0.0/16").is_private)

    def test_172_outside_private_range_is_public(self):
        self.assertEqual(self.kind("172.15.0.1"), "public")
        self.assertEqual(self.kind("172.32.0.1"), "public")

    def test_loopback_link_local_multicast(self):
        self.assertEqual(self.kind("127.0.0.1"), "loopback")
        self.assertEqual(self.kind("169.254.1.1"), "link-local")
        self.assertEqual(self.kind("224.0.0.1"), "multicast")
        self.assertEqual(self.kind("239.255.255.255"), "multicast")

    def test_cgnat_documentation_reserved_public(self):
        self.assertEqual(self.kind("100.64.0.1"), "shared")
        self.assertEqual(self.kind("192.0.2.1"), "documentation")
        self.assertEqual(self.kind("240.0.0.1"), "reserved")
        self.assertEqual(self.kind("255.255.255.255"), "reserved")
        self.assertEqual(self.kind("8.8.8.8"), "public")


class TestRelations(unittest.TestCase):
    def test_contains_ip(self):
        net = parse_network("192.168.1.0/24")
        self.assertTrue(net.contains_ip("192.168.1.200"))
        self.assertFalse(net.contains_ip("192.168.2.1"))

    def test_overlap_and_containment(self):
        big = parse_network("10.0.0.0/16")
        small = parse_network("10.0.5.0/24")
        apart = parse_network("10.1.0.0/24")
        self.assertTrue(big.overlaps(small))
        self.assertTrue(big.contains_network(small))
        self.assertTrue(small.is_subnet_of(big))
        self.assertFalse(big.overlaps(apart))
        self.assertFalse(small.contains_network(big))

    def test_adjacency(self):
        a = parse_network("192.168.0.0/25")
        b = parse_network("192.168.0.128/25")
        c = parse_network("192.168.1.0/25")
        self.assertTrue(a.is_adjacent(b))
        self.assertTrue(b.is_adjacent(a))
        self.assertFalse(a.is_adjacent(c))
        self.assertFalse(a.overlaps(b))

    def test_parent_and_sibling(self):
        net = parse_network("192.168.1.0/24")
        self.assertEqual(str(net.parent()), "192.168.0.0/23")
        self.assertEqual(str(net.sibling()), "192.168.0.0/24")
        self.assertIsNone(parse_network("0.0.0.0/0").parent())


class TestSplit(unittest.TestCase):
    def test_split_by_new_prefix(self):
        subnets = split_network(parse_network("192.168.1.0/24"), new_prefix=26)
        self.assertEqual([str(s) for s in subnets], [
            "192.168.1.0/26", "192.168.1.64/26",
            "192.168.1.128/26", "192.168.1.192/26",
        ])
        self.assertTrue(all(s.usable_hosts == 62 for s in subnets))

    def test_split_by_count_rounds_up_to_power_of_two(self):
        subnets = split_network(parse_network("10.0.0.0/24"), count=3)
        self.assertEqual(len(subnets), 4)
        self.assertTrue(all(s.prefix == 26 for s in subnets))

    def test_split_subnets_do_not_overlap_and_tile_parent(self):
        parent = parse_network("172.16.0.0/22")
        subnets = split_network(parent, count=8)
        self.assertEqual(sum(s.total_addresses for s in subnets),
                         parent.total_addresses)
        for i, a in enumerate(subnets):
            self.assertTrue(parent.contains_network(a))
            for b in subnets[i + 1:]:
                self.assertFalse(a.overlaps(b))

    def test_split_same_prefix_returns_itself(self):
        subnets = split_network(parse_network("10.0.0.0/24"), new_prefix=24)
        self.assertEqual([str(s) for s in subnets], ["10.0.0.0/24"])

    def test_split_rejects_impossible_requests(self):
        net = parse_network("192.168.1.0/30")
        with self.assertRaises(ValueError):
            split_network(net, count=8)          # would need /33
        with self.assertRaises(ValueError):
            split_network(net, new_prefix=24)    # supernet, not a split
        with self.assertRaises(ValueError):
            split_network(net, count=0)
        with self.assertRaises(ValueError):
            split_network(net)                   # neither argument
        with self.assertRaises(ValueError):
            split_network(net, count=2, new_prefix=31)  # both arguments


if __name__ == "__main__":
    unittest.main()
