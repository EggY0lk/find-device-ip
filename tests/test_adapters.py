"""Unit tests for src/discover/adapters.py.

Real-host tests exercise scapy against this machine's adapters. The
filtering/selection tests inject fake adapter rows so they pass on any
host, with or without Npcap installed.
"""

from __future__ import annotations

import pytest

import discover.adapters as adapter_mod
from discover.adapters import (
    Adapter,
    AdapterError,
    is_usable,
    list_adapters,
    resolve_for_arp,
    select_adapter,
    usable_adapters,
)


# --- real-host behavior -----------------------------------------------------


def test_list_adapters_returns_non_empty_on_real_host():
    rows = list_adapters()
    assert rows, "scapy should see at least one adapter on this host"
    for r in rows:
        assert isinstance(r, Adapter)
        assert vars(r) == {
            "index": r.index,
            "name": r.name,
            "friendly_name": r.friendly_name,
            "ipv4": r.ipv4,
            "mac": r.mac,
            "usable": r.usable,
        }
        assert isinstance(r.index, int) and isinstance(r.name, str)
        assert isinstance(r.friendly_name, str) and isinstance(r.ipv4, str)
        assert isinstance(r.mac, str) and isinstance(r.usable, bool)


# --- filtering --------------------------------------------------------------

FAKE_ROWS = [
    Adapter(index=0, name="eth0", friendly_name="Ethernet", ipv4="192.168.1.10", mac="aa:bb:cc:dd:ee:ff", usable=True),
    Adapter(index=1, name="lo", friendly_name="lo", ipv4="127.0.0.1", mac="00:00:00:00:00:00", usable=False),
    Adapter(index=2, name="eth1", friendly_name="eth1", ipv4="10.0.0.5", mac="00:00:00:00:00:00", usable=False),
    Adapter(index=3, name="wlan0", friendly_name="Wi-Fi", ipv4="127.0.0.1", mac="11:22:33:44:55:66", usable=False),
    Adapter(index=4, name="eth2", friendly_name="eth2", ipv4="0.0.0.0", mac="aa:bb:cc:dd:ee:01", usable=False),
]


def test_is_usable_flags_loopback_and_zero_mac():
    assert is_usable("192.168.1.10", "aa:bb:cc:dd:ee:ff") is True
    assert is_usable("127.0.0.1", "aa:bb:cc:dd:ee:ff") is False
    assert is_usable("10.0.0.5", "00:00:00:00:00:00") is False
    assert is_usable("0.0.0.0", "aa:bb:cc:dd:ee:ff") is False
    assert is_usable("", "aa:bb:cc:dd:ee:ff") is False
    assert is_usable("192.168.1.10", "") is False


def test_usable_adapters_filters_loopback_and_zero_mac(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    usable = usable_adapters()
    assert [a.name for a in usable] == ["eth0"]
    assert all(a.usable for a in usable)
    assert not any(
        a.ipv4.startswith("127.") or a.mac == "00:00:00:00:00:00" or a.ipv4 == "0.0.0.0"
        for a in usable
    )


# --- selection --------------------------------------------------------------

def test_select_adapter_by_index_returns_mac(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    chosen = select_adapter(0)
    assert chosen.mac == "aa:bb:cc:dd:ee:ff"
    assert chosen.name == "eth0"


def test_select_adapter_by_numeric_string_index(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    chosen = select_adapter("0")  # --iface always arrives from the CLI as a string
    assert chosen.mac == "aa:bb:cc:dd:ee:ff"


def test_select_adapter_by_name_returns_mac(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    chosen = select_adapter("eth0")
    assert (chosen.mac, chosen.name) == ("aa:bb:cc:dd:ee:ff", "eth0")


def test_select_adapter_by_case_insensitive_substring(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    chosen = select_adapter("ETH")  # matches eth0
    assert chosen.mac == "aa:bb:cc:dd:ee:ff"


def test_select_adapter_none_picks_first_usable(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    chosen = select_adapter(None)
    assert chosen.mac == "aa:bb:cc:dd:ee:ff"


def test_select_adapter_explicit_adapter_list(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    # Default pool is the full list; index 0 is the only usable row here.
    chosen = select_adapter(0, adapters=FAKE_ROWS)
    assert chosen.name == "eth0"
    # Index 1 is the loopback row: not usable for ARP sending.
    with pytest.raises(AdapterError):
        select_adapter(1, adapters=FAKE_ROWS)


def test_select_adapter_errors(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    with pytest.raises(AdapterError):
        select_adapter(99)
    with pytest.raises(AdapterError):
        select_adapter("no-such-adapter")


def test_select_adapter_empty_pool_raises(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: [])
    with pytest.raises(AdapterError):
        select_adapter(None)


def test_resolve_for_arp_returns_mac_and_device(monkeypatch):
    monkeypatch.setattr("discover.adapters.list_adapters", lambda: FAKE_ROWS)
    mac, device = resolve_for_arp(0)
    assert mac == "aa:bb:cc:dd:ee:ff"
    assert device == "eth0"


# --- graceful degradation ---------------------------------------------------

def test_list_adapters_empty_when_scapy_unavailable(monkeypatch):
    monkeypatch.setattr("discover.adapters._load_scapy", lambda: False)
    assert list_adapters() == []


# --- friendly-name resolution (Windows: netsh + getmac) ------------------

NETSH_INTERFACES = """\
Idx     Met         MTU          State                Name
------- ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
  5          30        1500  connected     Wi-Fi
 20           5        1500  disconnected  Ethernet
 16          25        1500  disconnected  Local Area Connection* 9
"""


def test_netsh_interface_names_parses_names_with_spaces():
    names = adapter_mod._netsh_interface_names(NETSH_INTERFACES)
    assert names == {
        1: "Loopback Pseudo-Interface 1",
        5: "Wi-Fi",
        20: "Ethernet",
        16: "Local Area Connection* 9",
    }


def test_netsh_interface_names_skips_header_and_separator():
    names = adapter_mod._netsh_interface_names("Idx Met MTU Name\n---\n")
    assert names == {}


NETSH_ADDRESSES = """\
Address 192.168.1.10 Parameters
---------------------------------------------------------
Interface Luid     : Wi-Fi
Address 192.168.1.254 Parameters
Address 10.0.0.5 Parameters
"""


def test_netsh_addresses_extracts_ipv4_only():
    assert adapter_mod._netsh_addresses(NETSH_ADDRESSES) == [
        "192.168.1.10",
        "192.168.1.254",
        "10.0.0.5",
    ]


GETMAC_CSV = """\
"Connection Name","Network Adapter","Physical Address","Transport Name"
"Wi-Fi","RZ616 Wi-Fi 6E","E8-65-38-BB-B2-7D","\\Device\\Tcpip_{22D41355-...}"
"Ethernet","Realtek PCIe","D8-43-AE-8B-47-E2","Media disconnected"
"Tailscale","Tailscale Tunnel","N/A","\\Device\\Tcpip_{37217669-...}"
"""


def test_normalize_mac_handles_dashes_and_case():
    assert adapter_mod._normalize_mac("E8-65-38-BB-B2-7D") == "e8:65:38:bb:b2:7d"
    assert adapter_mod._normalize_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"


def test_parse_getmac_csv_skips_macless_adapters():
    mapping = adapter_mod._parse_getmac_csv(GETMAC_CSV)
    assert mapping == {
        "e8:65:38:bb:b2:7d": "Wi-Fi",
        "d8:43:ae:8b:47:e2": "Ethernet",
    }


IP_TO_NAME = {"192.168.1.10": "Wi-Fi", "10.0.0.5": "Ethernet"}
MAC_TO_NAME = {"e8:65:38:bb:b2:7d": "Wi-Fi", "d8:43:ae:8b:47:e2": "Ethernet"}


def test_resolve_friendly_name_matches_mac_first(monkeypatch):
    monkeypatch.setattr(adapter_mod.sys, "platform", "win32")
    assert (
        adapter_mod._resolve_friendly_name(
            "\\Device\\NPF_{x}", "10.0.0.5", "e8:65:38:bb:b2:7d", IP_TO_NAME, MAC_TO_NAME
        )
        == "Wi-Fi"
    )


def test_resolve_friendly_name_falls_back_to_ipv4(monkeypatch):
    monkeypatch.setattr(adapter_mod.sys, "platform", "win32")
    assert (
        adapter_mod._resolve_friendly_name(
            "\\Device\\NPF_{y}", "10.0.0.5", "00:00:00:00:00:00", IP_TO_NAME, MAC_TO_NAME
        )
        == "Ethernet"
    )


def test_resolve_friendly_name_unknown_falls_back_to_device():
    device = "\\Device\\NPF_{z}"
    assert (
        adapter_mod._resolve_friendly_name(
            device, "172.16.0.1", "aa:bb:cc:dd:ee:ff", IP_TO_NAME, MAC_TO_NAME
        )
        == device
    )


def test_resolve_friendly_name_skips_loopback_and_zero_ipv4():
    # loopback IPv4 is in the map but must not be used to name the adapter
    ip_map = {"127.0.0.1": "Loopback Pseudo-Interface 1"}
    assert (
        adapter_mod._resolve_friendly_name(
            "\\Device\\NPF_{loop}", "127.0.0.1", "00:00:00:00:00:00", ip_map, {}
        )
        == "\\Device\\NPF_{loop}"
    )


def test_resolve_friendly_name_equals_device_name_off_windows(monkeypatch):
    monkeypatch.setattr(adapter_mod.sys, "platform", "linux")
    assert (
        adapter_mod._resolve_friendly_name(
            "eth0", "192.168.1.10", "aa:bb:cc:dd:ee:ff", IP_TO_NAME, MAC_TO_NAME
        )
        == "eth0"
    )


def test_list_adapters_windows_friendly_names(monkeypatch):
    """End-to-end: list_adapters resolves friendly names from canned
    netsh/getmac output on a Windows host without scapy."""
    def fake_run(cmd):
        if cmd == ["netsh", "interface", "ip", "show", "interfaces"]:
            return NETSH_INTERFACES
        if len(cmd) >= 5 and cmd[3] == "ipaddress":
            name = cmd[4]
            if "Wi-Fi" in name:
                return "Address 192.168.1.10 Parameters\n"
            if "Ethernet" in name:
                return "Address 10.0.0.5 Parameters\n"
            return ""
        if cmd[0] == "getmac":
            return GETMAC_CSV
        return ""

    monkeypatch.setattr(adapter_mod.sys, "platform", "win32")
    monkeypatch.setattr(adapter_mod, "_run", fake_run)
    monkeypatch.setattr(adapter_mod, "_load_scapy", lambda: True)
    monkeypatch.setattr(
        adapter_mod,
        "_get_if_list",
        lambda: [
            "\\Device\\NPF_{wifi}",
            "\\Device\\NPF_{eth}",
            "\\Device\\NPF_{loop}",
        ],
    )
    monkeypatch.setattr(
        adapter_mod,
        "_get_if_addr",
        lambda dev: {
            "\\Device\\NPF_{wifi}": "192.168.1.10",
            "\\Device\\NPF_{eth}": "10.0.0.5",
            "\\Device\\NPF_{loop}": "127.0.0.1",
        }[dev],
    )
    monkeypatch.setattr(
        adapter_mod,
        "_get_if_hwaddr",
        lambda dev: {
            "\\Device\\NPF_{wifi}": "e8:65:38:bb:b2:7d",
            "\\Device\\NPF_{eth}": "d8:43:ae:8b:47:e2",
            "\\Device\\NPF_{loop}": "00:00:00:00:00:00",
        }[dev],
    )

    rows = adapter_mod.list_adapters()
    assert [r.index for r in rows] == [0, 1, 2]
    assert rows[0].friendly_name == "Wi-Fi"      # resolved by MAC via getmac
    assert rows[1].friendly_name == "Ethernet"    # resolved by MAC via getmac
    assert rows[2].friendly_name == "\\Device\\NPF_{loop}"  # unresolved -> device name
    assert rows[0].name == "\\Device\\NPF_{wifi}"   # NPF device name preserved
    assert rows[0].usable is True
    assert rows[2].usable is False
