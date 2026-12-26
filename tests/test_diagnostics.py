"""Unit tests for the network and infrastructure diagnostics toolkit."""

import json
import socket
from pathlib import Path

import pytest

import layer_check
import subnet_inspector


SAMPLE_VLANS = Path(__file__).resolve().parents[1] / "sample_vlans.csv"


def test_inspect_standard_slash_24():
    info = subnet_inspector.inspect_subnet("192.168.10.0/24")
    assert info["network"] == "192.168.10.0"
    assert info["cidr"] == "192.168.10.0/24"
    assert info["netmask"] == "255.255.255.0"
    assert info["wildcard_mask"] == "0.0.0.255"
    assert info["broadcast"] == "192.168.10.255"
    assert info["first_usable_host"] == "192.168.10.1"
    assert info["last_usable_host"] == "192.168.10.254"
    assert info["total_addresses"] == 256
    assert info["usable_hosts"] == 254
    assert info["is_private"] is True


def test_inspect_accepts_interface_address_with_host_bits():
    info = subnet_inspector.inspect_subnet("10.20.30.45/28")
    assert info["address"] == "10.20.30.45"
    assert info["network"] == "10.20.30.32"
    assert info["broadcast"] == "10.20.30.47"
    assert info["usable_hosts"] == 14


def test_slash_31_uses_both_addresses():
    info = subnet_inspector.inspect_subnet("10.0.0.0/31")
    assert info["usable_hosts"] == 2
    assert info["first_usable_host"] == "10.0.0.0"
    assert info["last_usable_host"] == "10.0.0.1"
    assert info["broadcast"] is None


def test_slash_32_is_a_single_host():
    info = subnet_inspector.inspect_subnet("8.8.8.8/32")
    assert info["usable_hosts"] == 1
    assert info["first_usable_host"] == "8.8.8.8"
    assert info["is_private"] is False


def test_invalid_cidr_raises():
    with pytest.raises(ValueError):
        subnet_inspector.inspect_subnet("192.168.10.0/33")
    with pytest.raises(ValueError):
        subnet_inspector.inspect_subnet("not-an-address")


def test_sample_vlan_file_reports_overlaps():
    entries = subnet_inspector.load_vlan_subnets(SAMPLE_VLANS)
    assert [vlan for vlan, _ in entries] == ["10", "20", "30", "40"]
    overlaps = subnet_inspector.find_overlaps(entries)
    pairs = {(item["vlan_a"], item["vlan_b"]) for item in overlaps}
    assert ("10", "30") in pairs
    assert ("20", "40") in pairs
    assert len(overlaps) == 2
    contained = next(item for item in overlaps if item["vlan_a"] == "10")
    assert "contained" in contained["relation"]


def test_non_overlapping_subnets_are_clean(tmp_path):
    path = tmp_path / "vlans.csv"
    path.write_text("vlan,cidr\n10,192.168.10.0/24\n20,192.168.20.0/24\n", encoding="utf-8")
    entries = subnet_inspector.load_vlan_subnets(path)
    assert subnet_inspector.find_overlaps(entries) == []


def test_identical_subnets_are_reported(tmp_path):
    path = tmp_path / "vlans.csv"
    path.write_text("10,10.1.1.0/24\n20,10.1.1.0/24\n", encoding="utf-8")
    overlaps = subnet_inspector.find_overlaps(subnet_inspector.load_vlan_subnets(path))
    assert len(overlaps) == 1
    assert overlaps[0]["relation"] == "identical"


def test_invalid_vlan_row_raises(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text("vlan,cidr\n10,999.1.1.0/24\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid CIDR"):
        subnet_inspector.load_vlan_subnets(path)


def test_subnet_cli_json(capsys):
    code = subnet_inspector.main(["192.168.10.0/24", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["usable_hosts"] == 254


def test_overlap_cli_exit_code(capsys):
    code = subnet_inspector.main(["--overlaps", str(SAMPLE_VLANS)])
    assert code == 1
    assert "Overlapping pairs" in capsys.readouterr().out


def test_parse_ports_deduplicates_and_validates():
    assert layer_check.parse_ports("443, 80, 443") == [443, 80]
    with pytest.raises(ValueError):
        layer_check.parse_ports("70000")
    with pytest.raises(ValueError):
        layer_check.parse_ports("https")
    with pytest.raises(ValueError):
        layer_check.parse_ports(" , ")


def test_ip_literal_skips_dns_lookup(monkeypatch):
    def fail_lookup(*args, **kwargs):
        raise AssertionError("DNS lookup should not run for an IP literal")

    monkeypatch.setattr(layer_check.socket, "getaddrinfo", fail_lookup)
    result = layer_check.resolve_host("192.0.2.10")
    assert result["resolved"] is True
    assert result["is_ip_literal"] is True
    assert result["addresses"] == ["192.0.2.10"]


def test_dns_failure_is_recorded(monkeypatch):
    def fail_lookup(*args, **kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(layer_check.socket, "getaddrinfo", fail_lookup)
    result = layer_check.resolve_host("missing.example")
    assert result["resolved"] is False
    assert result["addresses"] == []
    assert "not known" in result["error"]


def test_dns_success_collects_unique_addresses(monkeypatch):
    def fake_lookup(host, port, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.11", 0)),
        ]

    monkeypatch.setattr(layer_check.socket, "getaddrinfo", fake_lookup)
    result = layer_check.resolve_host("app.example")
    assert result["addresses"] == ["192.0.2.10", "192.0.2.11"]


class _FakeConnection:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_tcp_open(monkeypatch):
    monkeypatch.setattr(
        layer_check.socket,
        "create_connection",
        lambda address, timeout: _FakeConnection(),
    )
    result = layer_check.check_tcp_port("192.0.2.10", 443, timeout=1)
    assert result["status"] == "open"
    assert result["error"] is None


def test_tcp_refused(monkeypatch):
    def refuse(address, timeout):
        raise ConnectionRefusedError()

    monkeypatch.setattr(layer_check.socket, "create_connection", refuse)
    result = layer_check.check_tcp_port("192.0.2.10", 22, timeout=1)
    assert result["status"] == "refused"


def test_tcp_timeout(monkeypatch):
    def timed_out(address, timeout):
        raise socket.timeout()

    monkeypatch.setattr(layer_check.socket, "create_connection", timed_out)
    result = layer_check.check_tcp_port("192.0.2.10", 22, timeout=1)
    assert result["status"] == "timeout"


def test_report_when_dns_fails(monkeypatch):
    monkeypatch.setattr(
        layer_check,
        "resolve_host",
        lambda host, timeout=3: {
            "host": host,
            "resolved": False,
            "addresses": [],
            "is_ip_literal": False,
            "error": "Name or service not known",
            "elapsed_ms": 1.0,
        },
    )
    report = layer_check.run_checks("missing.example", [443])
    assert report["tcp"] == []
    assert report["summary"]["dns_resolved"] is False
    assert report["next_step"]["layer"] == "Layer 7 / DNS"
    json.dumps(report)


def test_report_all_ports_open(monkeypatch):
    monkeypatch.setattr(
        layer_check,
        "resolve_host",
        lambda host, timeout=3: {
            "host": host,
            "resolved": True,
            "addresses": ["192.0.2.10"],
            "is_ip_literal": False,
            "error": None,
            "elapsed_ms": 1.0,
        },
    )
    monkeypatch.setattr(
        layer_check,
        "check_tcp_port",
        lambda address, port, timeout=3: {
            "address": address,
            "port": port,
            "status": "open",
            "error": None,
            "elapsed_ms": 2.0,
        },
    )
    report = layer_check.run_checks("app.example", [443, 80])
    assert report["summary"]["all_ports_open"] is True
    assert report["summary"]["ports_open"] == [443, 80]
    assert report["next_step"]["layer"] == "Layer 4"


def test_report_timeout_points_to_layer_3():
    dns = {"resolved": True}
    ports = [{"status": "timeout"}, {"status": "unreachable"}]
    step = layer_check.next_step(dns, ports)
    assert step["layer"] == "Layer 3"


def test_layer_cli_writes_json(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        layer_check,
        "run_checks",
        lambda host, ports, timeout=3: {
            "checked_at": "2026-12-26T00:00:00Z",
            "target": host,
            "timeout_seconds": timeout,
            "dns": {
                "host": host,
                "resolved": True,
                "addresses": ["192.0.2.10"],
                "is_ip_literal": False,
                "error": None,
                "elapsed_ms": 1.0,
            },
            "tcp": [
                {
                    "address": "192.0.2.10",
                    "port": ports[0],
                    "status": "open",
                    "error": None,
                    "elapsed_ms": 1.0,
                }
            ],
            "summary": {
                "dns_resolved": True,
                "ports_checked": 1,
                "ports_open": ports,
                "all_ports_open": True,
            },
            "next_step": {"layer": "Layer 4", "guidance": "ok"},
        },
    )
    output = tmp_path / "report.json"
    code = layer_check.main(["app.example", "--ports", "443", "--json", "--output", str(output)])
    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    saved = json.loads(output.read_text(encoding="utf-8"))
    assert printed["target"] == "app.example"
    assert saved["summary"]["ports_open"] == [443]
