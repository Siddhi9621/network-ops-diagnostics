#!/usr/bin/env python3
"""DNS and TCP reachability checks with a Layer 1-4 troubleshooting note.

Uses only the Python standard library. The check follows a bottom-up order:
name resolution first, then TCP connectivity to each requested port.
The JSON report records what succeeded, what failed, and the next layer
to inspect. It does not change device configuration.

Examples:
    python3 layer_check.py example.com --ports 443,80
    python3 layer_check.py 192.168.10.1 --ports 22 --timeout 2 --json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import time
from datetime import datetime, timezone


DEFAULT_PORTS = (443, 80)
DEFAULT_TIMEOUT = 3.0


def parse_ports(value: str) -> list[int]:
    """Parse a comma-separated port list and reject values outside 1-65535."""
    ports: list[int] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError as exc:
            raise ValueError(f"Invalid port {part!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"Port {port} is outside the valid range 1-65535")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("At least one TCP port is required")
    return ports


def resolve_host(host: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Resolve a hostname or confirm that the target is already an IP address."""
    host = host.strip()
    if not host:
        raise ValueError("Host is required")

    try:
        ipaddress.ip_address(host)
        return {
            "host": host,
            "resolved": True,
            "addresses": [host],
            "is_ip_literal": True,
            "error": None,
            "elapsed_ms": 0.0,
        }
    except ValueError:
        pass

    started = time.perf_counter()
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses: list[str] = []
        for family, _, _, _, sockaddr in results:
            address = sockaddr[0]
            if address not in addresses:
                addresses.append(address)
        return {
            "host": host,
            "resolved": bool(addresses),
            "addresses": addresses,
            "is_ip_literal": False,
            "error": None if addresses else "No addresses returned",
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        }
    except socket.gaierror as exc:
        return {
            "host": host,
            "resolved": False,
            "addresses": [],
            "is_ip_literal": False,
            "error": str(exc),
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        }
    finally:
        socket.setdefaulttimeout(previous)


def check_tcp_port(address: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Attempt a TCP connection and classify the result."""
    started = time.perf_counter()
    try:
        with socket.create_connection((address, port), timeout=timeout):
            status = "open"
            error = None
    except socket.timeout:
        status = "timeout"
        error = f"No response within {timeout:g}s"
    except ConnectionRefusedError:
        status = "refused"
        error = "Connection refused"
    except OSError as exc:
        status = "unreachable"
        error = str(exc)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "address": address,
        "port": port,
        "status": status,
        "error": error,
        "elapsed_ms": elapsed_ms,
    }


def next_step(dns: dict, port_results: list[dict]) -> dict:
    """Map the observed results to the next OSI layer worth inspecting.

    This is a runbook hint, not a diagnosis of a specific device.
    """
    if not dns["resolved"]:
        return {
            "layer": "Layer 7 / DNS",
            "guidance": (
                "Name resolution failed. Confirm the hostname, DNS server "
                "reachability, and resolver configuration before checking ports."
            ),
        }

    statuses = {item["status"] for item in port_results}
    if port_results and statuses == {"open"}:
        return {
            "layer": "Layer 4",
            "guidance": (
                "DNS resolved and every requested TCP port accepted a connection. "
                "If the service still fails, inspect the application response next."
            ),
        }
    if "open" in statuses:
        return {
            "layer": "Layer 4",
            "guidance": (
                "At least one TCP port is reachable, so basic IP connectivity works. "
                "Investigate the closed, refused, or timed-out ports individually."
            ),
        }
    if statuses == {"refused"}:
        return {
            "layer": "Layer 4",
            "guidance": (
                "The host answered and refused the connection. The path is up; "
                "check whether the service is listening on the requested port."
            ),
        }
    if "timeout" in statuses or "unreachable" in statuses:
        return {
            "layer": "Layer 3",
            "guidance": (
                "The name resolved, but no TCP port completed a connection. "
                "Check routing, ACLs, and firewall policy, then verify Layer 1/2 "
                "link state if the host itself is unreachable."
            ),
        }
    return {
        "layer": "Layer 3",
        "guidance": "No TCP results were collected. Re-run the check with at least one port.",
    }


def run_checks(host: str, ports: list[int], timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Run DNS resolution and TCP checks, then return a structured report."""
    dns = resolve_host(host, timeout=timeout)
    port_results: list[dict] = []
    if dns["resolved"]:
        target = dns["addresses"][0]
        for port in ports:
            port_results.append(check_tcp_port(target, port, timeout=timeout))

    open_ports = [item["port"] for item in port_results if item["status"] == "open"]
    return {
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": host.strip(),
        "timeout_seconds": timeout,
        "dns": dns,
        "tcp": port_results,
        "summary": {
            "dns_resolved": dns["resolved"],
            "ports_checked": len(port_results),
            "ports_open": open_ports,
            "all_ports_open": bool(port_results) and len(open_ports) == len(port_results),
        },
        "next_step": next_step(dns, port_results),
    }


def format_report(report: dict) -> str:
    dns = report["dns"]
    lines = [
        f"Target:     {report['target']}",
        f"Checked at: {report['checked_at']}",
        "",
        "DNS",
        f"  Resolved:  {'yes' if dns['resolved'] else 'no'}",
        f"  Addresses: {', '.join(dns['addresses']) if dns['addresses'] else 'none'}",
    ]
    if dns["error"]:
        lines.append(f"  Error:     {dns['error']}")
    lines.append("")
    lines.append("TCP")
    if not report["tcp"]:
        lines.append("  No port checks were run.")
    for item in report["tcp"]:
        detail = f" ({item['error']})" if item["error"] else ""
        lines.append(
            f"  {item['address']}:{item['port']}  {item['status']}  {item['elapsed_ms']} ms{detail}"
        )
    step = report["next_step"]
    lines.extend(["", f"Next step ({step['layer']}): {step['guidance']}"])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check DNS resolution and TCP port reachability, and print a Layer 1-4 next step."
    )
    parser.add_argument("host", help="Hostname or IP address to check")
    parser.add_argument(
        "--ports",
        default="443,80",
        help="Comma-separated TCP ports (default: 443,80)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="Timeout in seconds for DNS and each TCP check (default: 3)",
    )
    parser.add_argument("--json", action="store_true", help="Print the report as JSON")
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="Also write the JSON report to FILE",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report = run_checks(args.host, ports, timeout=args.timeout)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))

    if not report["dns"]["resolved"]:
        return 1
    if report["tcp"] and not report["summary"]["all_ports_open"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
