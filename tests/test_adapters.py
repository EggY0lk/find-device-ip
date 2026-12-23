"""Unit tests for src/discover/adapters.py.

Real-host tests exercise scapy against this machine's adapters. The
filtering/selection tests inject fake adapter rows so they pass on any
host, with or without Npcap installed.
"""

from __future__ import annotations

import pytest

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
            "ipv4": r.ipv4,
            "mac": r.mac,
            "usable": r.usable,
        }
        assert isinstance(r.index, int) and isinstance(r.name, str)
        assert isinstance(r.ipv4, str) and isinstance(r.mac, str)
        assert isinstance(r.usable, bool)


# --- filtering --------------------------------------------------------------

FAKE_ROWS = [
    Adapter(index=0, name="eth0", ipv4="192.168.1.10", mac="aa:bb:cc:dd:ee:ff", usable=True),
    Adapter(index=1, name="lo", ipv4="127.0.0.1", mac="00:00:00:00:00:00", usable=False),
    Adapter(index=2, name="eth1", ipv4="10.0.0.5", mac="00:00:00:00:00:00", usable=False),
    Adapter(index=3, name="wlan0", ipv4="127.0.0.1", mac="11:22:33:44:55:66", usable=False),
    Adapter(index=4, name="eth2", ipv4="0.0.0.0", mac="aa:bb:cc:dd:ee:01", usable=False),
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
