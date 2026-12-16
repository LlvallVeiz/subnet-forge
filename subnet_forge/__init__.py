"""subnet-forge: an IPv4 subnet toolkit built from scratch (stdlib only).

Public API re-exported here; see :mod:`subnet_forge.core`,
:mod:`subnet_forge.vlsm`, and :mod:`subnet_forge.summarize`.
"""

from .core import (
    Network,
    address_class,
    classify_address,
    format_ipv4,
    mask_to_prefix,
    parse_ipv4,
    parse_network,
    prefix_to_mask,
    split_network,
)
from .summarize import aggregate, common_prefix
from .vlsm import Allocation, Requirement, VlsmResult, allocate_vlsm, block_for_hosts

__version__ = "1.0.0"

__all__ = [
    "Network",
    "Requirement",
    "Allocation",
    "VlsmResult",
    "parse_ipv4",
    "format_ipv4",
    "parse_network",
    "prefix_to_mask",
    "mask_to_prefix",
    "classify_address",
    "address_class",
    "split_network",
    "allocate_vlsm",
    "block_for_hosts",
    "aggregate",
    "common_prefix",
    "__version__",
]
