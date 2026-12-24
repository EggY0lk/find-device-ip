import time

from scapy.all import ARP, Ether

import discover.scanner as s

OWN = "aa:bb:cc:dd:ee:ff"


class Sniffer:
    running = False

    def __init__(self, **_):
        pass

    def start(self):
        pass


def _fake(monkeypatch, answer_sender=None):
    def srp(packets, **_):
        return [
            (p, Ether() / ARP(op=2, psrc=p[ARP].pdst, hwsrc="11:22:33:44:55:66"))
            for p in packets
            if p[ARP].psrc == answer_sender
        ], []

    monkeypatch.setattr(s, "srp", srp)
    monkeypatch.setattr(s, "AsyncSniffer", Sniffer)
    monkeypatch.setattr(s, "get_if_hwaddr", lambda _: OWN)


def test_fallback_sender_finds_device(monkeypatch):
    _fake(monkeypatch, "192.168.0.253")
    result = s.scan("x", target_ips=["192.168.0.1"], timeout_s=1)
    assert result["hits"][0]["ip"] == "192.168.0.1"


def test_timeout_bounds_full_range(monkeypatch):
    _fake(monkeypatch)
    start = time.monotonic()
    assert s.scan("x", full_range=True, timeout_s=0.5)["status"] == "not_found"
    assert time.monotonic() - start < 5


def test_sender_never_equals_target():
    assert s._packets(OWN, ["192.168.0.254"], "254") == []
