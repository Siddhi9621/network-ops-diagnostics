# Network & Infrastructure Diagnostics Toolkit

A small Python 3 toolkit for two routine network checks: inspecting an IPv4 subnet, and confirming whether a host resolves and accepts TCP connections. It uses only the Python standard library. The unit tests use `pytest`.

This is a personal engineering project built around Cisco CCNA subnetting and the Layer 1–4 troubleshooting sequence used in data center operations. It does not configure devices and it is not a production monitoring system.

## Architecture

| Component | Responsibility |
| --- | --- |
| `subnet_inspector.py` | Parses an IPv4 CIDR or interface address and reports the network, mask, wildcard mask, broadcast, usable host range, and address counts. A second mode reads VLAN subnets from CSV and reports overlapping address space. |
| `layer_check.py` | Resolves a hostname, tests TCP connectivity to one or more ports, and writes a structured report with the next troubleshooting step. |
| `sample_vlans.csv` | Example VLAN plan with two intentional overlaps, used by the overlap checker and the tests. |
| `tests/test_diagnostics.py` | Unit tests for subnet math, overlap detection, port parsing, DNS and TCP result handling, and JSON output. Network calls in these tests are mocked. |

```
network-ops-diagnostics/
├── subnet_inspector.py
├── layer_check.py
├── sample_vlans.csv
├── pytest.ini
├── tests/
│   └── test_diagnostics.py
└── README.md
```

## Quick Start

Requires Python 3.9 or newer. The scripts themselves have no third-party dependencies.

```bash
python3 subnet_inspector.py 192.168.10.0/24
python3 subnet_inspector.py --overlaps sample_vlans.csv
python3 layer_check.py example.com --ports 443,80
```

Add `--json` to either tool for machine-readable output. `layer_check.py` can also save the JSON report with `--output report.json`.

Install the test dependency and run the suite:

```bash
python3 -m pip install pytest
python3 -m pytest
```

## Example Output

Inspect a subnet. An interface address with host bits set, such as `192.168.10.25/24`, is accepted and reduced to its network.

```
Input:              192.168.10.0/24
Network:            192.168.10.0/24
Prefix length:      /24
Netmask:            255.255.255.0
Wildcard mask:      0.0.0.255
Broadcast:          192.168.10.255
First usable host:  192.168.10.1
Last usable host:   192.168.10.254
Total addresses:    256
Usable hosts:       254
Private (RFC 1918): yes
```

Check a VLAN plan for overlapping subnets. The command exits with status 1 when an overlap is found.

```
VLAN subnets checked: 4
Overlapping pairs:    2
  VLAN 10 (192.168.10.0/24) and VLAN 30 (192.168.10.128/25): 192.168.10.128/25 is contained in 192.168.10.0/24
  VLAN 20 (192.168.20.0/24) and VLAN 40 (192.168.20.0/25): 192.168.20.0/25 is contained in 192.168.20.0/24
```

Run a reachability check. DNS is evaluated first. TCP ports are tested only after the name resolves. The next-step note points to the layer that the observed result makes worth checking.

```
Target:     127.0.0.1
Checked at: 2026-12-26T20:16:20Z

DNS
  Resolved:  yes
  Addresses: 127.0.0.1

TCP
  127.0.0.1:9  refused  2.3 ms (Connection refused)
  127.0.0.1:80  refused  0.1 ms (Connection refused)

Next step (Layer 4): The host answered and refused the connection. The path is up; check whether the service is listening on the requested port.
```

`/31` links follow RFC 3021, so both addresses are counted as usable. A `/32` is reported as a single host route.

## Test Results

```
......................                                                   [100%]
22 passed in 0.05s
```

## Skills Demonstrated

- IPv4 addressing, CIDR, subnet masks, and VLAN overlap analysis
- DNS resolution and TCP reachability checks
- Layered troubleshooting notes from name resolution through transport
- Python standard library design, command-line interfaces, and JSON reporting
- Automated unit testing with pytest
