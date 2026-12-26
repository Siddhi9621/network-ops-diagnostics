#!/usr/bin/env python3
"""IPv4 CIDR inspection and VLAN subnet overlap checks.

Uses only the Python standard library (ipaddress, argparse, json).

Examples:
    python3 subnet_inspector.py 192.168.10.0/24
    python3 subnet_inspector.py 10.0.0.0/30 --json
    python3 subnet_inspector.py --overlaps vlans.csv
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from pathlib import Path


def inspect_subnet(cidr: str) -> dict:
    """Return addressing details for an IPv4 network or interface CIDR.

    Host bits may be set (for example 192.168.10.25/24). The network is
    derived with strict=False so an interface address is accepted.
    """
    interface = ipaddress.IPv4Interface(cidr.strip())
    network = interface.network
    prefix = network.prefixlen
    total = network.num_addresses

    if prefix == 32:
        first_host = last_host = str(network.network_address)
        usable = 1
        broadcast = None
    elif prefix == 31:
        # RFC 3021: both addresses of a /31 are usable on point-to-point links.
        first_host = str(network.network_address)
        last_host = str(network.broadcast_address)
        usable = 2
        broadcast = None
    else:
        first_host = str(network.network_address + 1)
        last_host = str(network.broadcast_address - 1)
        usable = total - 2
        broadcast = str(network.broadcast_address)

    return {
        "input": cidr.strip(),
        "address": str(interface.ip),
        "network": str(network.network_address),
        "prefix_length": prefix,
        "cidr": str(network),
        "netmask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "broadcast": broadcast,
        "first_usable_host": first_host,
        "last_usable_host": last_host,
        "total_addresses": total,
        "usable_hosts": usable,
        "is_private": network.is_private,
    }


def load_vlan_subnets(path: str | Path) -> list[tuple[str, ipaddress.IPv4Network]]:
    """Load VLAN subnet rows from a CSV with columns: vlan, cidr.

    A header row is optional. Blank lines and lines starting with # are ignored.
    """
    rows: list[tuple[str, ipaddress.IPv4Network]] = []
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)
        for line_no, row in enumerate(reader, start=1):
            if not row or not "".join(row).strip() or row[0].strip().startswith("#"):
                continue
            if len(row) < 2:
                raise ValueError(f"Line {line_no}: expected 'vlan,cidr', got {row!r}")
            vlan = row[0].strip()
            cidr = row[1].strip()
            if vlan.lower() == "vlan" and cidr.lower() == "cidr":
                continue
            try:
                network = ipaddress.IPv4Network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"Line {line_no}: invalid CIDR {cidr!r}: {exc}") from exc
            rows.append((vlan, network))
    return rows


def find_overlaps(
    entries: list[tuple[str, ipaddress.IPv4Network]],
) -> list[dict]:
    """Return every pair of VLAN subnets that share address space."""
    overlaps: list[dict] = []
    for i, (vlan_a, net_a) in enumerate(entries):
        for vlan_b, net_b in entries[i + 1 :]:
            if not net_a.overlaps(net_b):
                continue
            if net_a == net_b:
                relation = "identical"
            elif net_a.subnet_of(net_b):
                relation = f"{net_a} is contained in {net_b}"
            elif net_b.subnet_of(net_a):
                relation = f"{net_b} is contained in {net_a}"
            else:
                relation = "partial overlap"
            overlaps.append(
                {
                    "vlan_a": vlan_a,
                    "subnet_a": str(net_a),
                    "vlan_b": vlan_b,
                    "subnet_b": str(net_b),
                    "relation": relation,
                }
            )
    return overlaps


def format_inspection(info: dict) -> str:
    broadcast = info["broadcast"] if info["broadcast"] is not None else "n/a (point-to-point or host route)"
    lines = [
        f"Input:              {info['input']}",
        f"Network:            {info['cidr']}",
        f"Prefix length:      /{info['prefix_length']}",
        f"Netmask:            {info['netmask']}",
        f"Wildcard mask:      {info['wildcard_mask']}",
        f"Broadcast:          {broadcast}",
        f"First usable host:  {info['first_usable_host']}",
        f"Last usable host:   {info['last_usable_host']}",
        f"Total addresses:    {info['total_addresses']}",
        f"Usable hosts:       {info['usable_hosts']}",
        f"Private (RFC 1918): {'yes' if info['is_private'] else 'no'}",
    ]
    return "\n".join(lines)


def format_overlaps(entries: list, overlaps: list[dict]) -> str:
    lines = [f"VLAN subnets checked: {len(entries)}"]
    if not overlaps:
        lines.append("No overlapping VLAN subnets found.")
        return "\n".join(lines)
    lines.append(f"Overlapping pairs:    {len(overlaps)}")
    for item in overlaps:
        lines.append(
            f"  VLAN {item['vlan_a']} ({item['subnet_a']}) and "
            f"VLAN {item['vlan_b']} ({item['subnet_b']}): {item['relation']}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect an IPv4 CIDR block or check VLAN subnets for overlap."
    )
    parser.add_argument("cidr", nargs="?", help="IPv4 network or interface, for example 192.168.10.0/24")
    parser.add_argument(
        "--overlaps",
        metavar="CSV",
        help="CSV of VLAN subnets (columns: vlan,cidr) to check for overlapping address space",
    )
    parser.add_argument("--json", action="store_true", help="Print the result as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if bool(args.cidr) == bool(args.overlaps):
        parser.error("provide either a CIDR to inspect or --overlaps CSV, not both")

    try:
        if args.overlaps:
            entries = load_vlan_subnets(args.overlaps)
            overlaps = find_overlaps(entries)
            if args.json:
                payload = {
                    "subnets_checked": [
                        {"vlan": vlan, "subnet": str(network)} for vlan, network in entries
                    ],
                    "overlap_count": len(overlaps),
                    "overlaps": overlaps,
                }
                print(json.dumps(payload, indent=2))
            else:
                print(format_overlaps(entries, overlaps))
            return 1 if overlaps else 0

        info = inspect_subnet(args.cidr)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(format_inspection(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
