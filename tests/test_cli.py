"""Unit tests for src/discover/cli.py.

Covers CLI argument parsing and output formatting. The scanner is mocked --
no live packets are ever sent and no real adapters are required.
"""

from __future__ import annotations

import pytest

from discover.adapters import Adapter
from discover.cli import build_parser, main

IFACE = "eth0"
MAC = "aa:bb:cc:dd:ee:ff"
OTHER_MAC = "11:22:33:44:55:66"


class ScanRecorder:
    """Fake stand-in for discover.scanner.scan; records the kwargs of each call."""

    def __init__(self, result):
        self.result = result
        self.calls = []

    def __call__(
        self,
        iface,
        target_ips=None,
        full_range=False,
        all_hits=False,
        timeout_s=30.0,
    ):
        self.calls.append(
            {
                "iface": iface,
                "target_ips": target_ips,
                "full_range": full_range,
                "all_hits": all_hits,
                "timeout_s": timeout_s,
            }
        )
        return self.result


def _install_mocks(monkeypatch, scan_result):
    rows = [
        Adapter(
            index=0,
            name=IFACE,
            friendly_name="Ethernet",
            ipv4="192.168.1.10",
            mac=MAC,
            usable=True,
        ),
        Adapter(
            index=1,
            name="lo",
            friendly_name="Loopback",
            ipv4="127.0.0.1",
            mac="00:00:00:00:00:00",
            usable=False,
        ),
    ]
    monkeypatch.setattr("discover.cli.list_adapters", lambda: rows)
    monkeypatch.setattr(
        "discover.cli.resolve_for_arp", lambda iface: (MAC, IFACE)
    )
    recorder = ScanRecorder(scan_result)
    monkeypatch.setattr("discover.cli.scanner.scan", recorder)
    return recorder


FOUND_FLAT = {
    "status": "found",
    "hits": [
        {"ip": "192.168.1.1", "mac": MAC, "source": "ARP reply", "stage": "common defaults"},
        {"ip": "192.168.1.2", "mac": OTHER_MAC, "source": "passively heard", "stage": "explicit targets"},
    ],
    "scanned": {
        "adapters": [IFACE],
        "ranges": [{"name": "common defaults", "count": 8}],
    },
}

NOT_FOUND = {
    "status": "not_found",
    "hits": [],
    "scanned": {
        "adapters": [IFACE],
        "ranges": [
            {"name": "common defaults", "count": 8},
            {"name": "192.168/16", "count": 512},
        ],
    },
}

GROUPED = {
    "status": "found",
    "hits": [
        {
            "mac": MAC,
            "ips": [
                {"ip": "192.168.1.1", "source": "ARP reply", "stage": "common defaults"},
                {"ip": "192.168.1.2", "source": "ARP reply", "stage": "explicit targets"},
            ],
        }
    ],
    "scanned": {
        "adapters": [IFACE],
        "ranges": [{"name": "common defaults", "count": 8}],
    },
}


# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------


def test_parser_defaults():
    args = build_parser().parse_args([])
    assert args.list is False
    assert args.iface is None
    assert args.target_ips is None
    assert args.full_range is False
    assert args.all_hits is False
    assert args.timeout == 30.0
    assert args.quiet is False


def test_parser_all_flags():
    args = build_parser().parse_args(
        [
            "--list",
            "--iface",
            "3",
            "--target-ips",
            "10.0.0.1,10.0.0.2",
            "--full-range",
            "--all",
            "--timeout",
            "12.5",
            "--quiet",
        ]
    )
    assert args.list is True
    assert args.iface == "3"
    assert args.target_ips == "10.0.0.1,10.0.0.2"
    assert args.full_range is True
    assert args.all_hits is True
    assert args.timeout == 12.5
    assert args.quiet is True


def test_iface_required_without_list():
    with pytest.raises(SystemExit) as excinfo:
        main(["--timeout", "5"])
    assert excinfo.value.code == 2


# ---------------------------------------------------------------------------
# options are forwarded to scanner.scan
# ---------------------------------------------------------------------------


def test_scan_receives_resolved_adapter_and_options(monkeypatch):
    recorder = _install_mocks(monkeypatch, FOUND_FLAT)
    code = main(
        ["--iface", "0", "--target-ips", "10.0.0.1, 10.0.0.2 ,", "--timeout", "12.5"]
    )
    assert code == 0
    assert recorder.calls == [
        {
            "iface": IFACE,
            "target_ips": ["10.0.0.1", "10.0.0.2"],
            "full_range": False,
            "all_hits": False,
            "timeout_s": 12.5,
        }
    ]


def test_default_timeout_is_thirty_seconds(monkeypatch):
    recorder = _install_mocks(monkeypatch, FOUND_FLAT)
    main(["--iface", "0"])
    assert recorder.calls[0]["timeout_s"] == 30.0


def test_full_range_and_all_forwarded(monkeypatch):
    recorder = _install_mocks(monkeypatch, GROUPED)
    main(["--iface", "0", "--full-range", "--all"])
    call = recorder.calls[0]
    assert call["full_range"] is True
    assert call["all_hits"] is True


# ---------------------------------------------------------------------------
# output formatting: found
# ---------------------------------------------------------------------------


def test_found_prints_ip_mac_source_stage_and_exits_zero(monkeypatch, capsys):
    recorder = _install_mocks(monkeypatch, FOUND_FLAT)
    code = main(["--iface", "0"])

    assert code == 0
    out = capsys.readouterr().out
    assert "192.168.1.1 aa:bb:cc:dd:ee:ff ARP reply common defaults" in out
    assert "192.168.1.2 11:22:33:44:55:66 passively heard explicit targets" in out


def test_all_groups_hits_by_mac(monkeypatch, capsys):
    recorder = _install_mocks(monkeypatch, GROUPED)
    code = main(["--iface", "0", "--all"])

    assert code == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert MAC in lines
    assert "    192.168.1.1 ARP reply common defaults" in lines
    assert "    192.168.1.2 ARP reply explicit targets" in lines
    # MAC header precedes its IPs.
    assert lines.index(MAC) < lines.index("    192.168.1.1 ARP reply common defaults")


# ---------------------------------------------------------------------------
# output formatting: not_found
# ---------------------------------------------------------------------------


def test_not_found_prints_scanned_report_and_exits_nonzero(monkeypatch, capsys):
    recorder = _install_mocks(monkeypatch, NOT_FOUND)
    code = main(["--iface", "0"])

    assert code == 1
    out = capsys.readouterr().out
    assert "No devices found." in out
    assert f"Adapter: {IFACE} mac={MAC}" in out
    assert "Range: common defaults: 8 targets" in out
    assert "Range: 192.168/16: 512 targets" in out


# ---------------------------------------------------------------------------
# --quiet
# ---------------------------------------------------------------------------


def test_quiet_suppresses_selection_echo(monkeypatch, capsys):
    recorder = _install_mocks(monkeypatch, FOUND_FLAT)
    code = main(["--iface", "0", "--quiet"])

    assert code == 0
    out = capsys.readouterr().out
    assert "Selected:" not in out
    assert "192.168.1.1 aa:bb:cc:dd:ee:ff ARP reply common defaults" in out


# ---------------------------------------------------------------------------
# --list
# ---------------------------------------------------------------------------


def test_list_prints_adapters_and_exits_zero(monkeypatch, capsys):
    monkeypatch.setattr(
        "discover.cli.list_adapters",
        lambda: [
            Adapter(
                index=0,
                name=IFACE,
                friendly_name="Ethernet",
                ipv4="192.168.1.10",
                mac=MAC,
                usable=True,
            )
        ],
    )
    monkeypatch.setattr(
        "discover.cli.resolve_for_arp", lambda iface: (MAC, IFACE)
    )
    monkeypatch.setattr("discover.cli.scanner.scan", lambda *a, **k: NOT_FOUND)

    code = main(["--list"])

    assert code == 0
    out = capsys.readouterr().out
    # index | friendly name | NPF device | IPv4 | MAC | usable
    listed = [line for line in out.splitlines() if "|" in line][0]
    fields = [field.strip() for field in listed.split("|")]
    assert fields == ["[*]  0", "Ethernet", IFACE, "192.168.1.10", MAC, "True"]


def test_list_with_no_adapters_exits_nonzero(monkeypatch, capsys):
    monkeypatch.setattr("discover.cli.list_adapters", lambda: [])
    monkeypatch.setattr(
        "discover.cli.resolve_for_arp", lambda iface: (MAC, IFACE)
    )
    monkeypatch.setattr("discover.cli.scanner.scan", lambda *a, **k: NOT_FOUND)

    code = main(["--list"])

    assert code == 1
    assert "No adapters found" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# adapter selection errors
# ---------------------------------------------------------------------------


def test_adapter_error_prints_message_and_exits_nonzero(monkeypatch, capsys):
    from discover.adapters import AdapterError

    monkeypatch.setattr("discover.cli.list_adapters", lambda: [])
    monkeypatch.setattr(
        "discover.cli.resolve_for_arp",
        lambda iface: (_ for _ in ()).throw(AdapterError("no usable adapter")),
    )
    monkeypatch.setattr("discover.cli.scanner.scan", lambda *a, **k: NOT_FOUND)

    code = main(["--iface", "99"])

    assert code == 1
    assert "Error: no usable adapter" in capsys.readouterr().out
