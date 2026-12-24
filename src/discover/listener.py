"""Extract device addresses from passively captured frames.

LLDP/CDP are not parsed: the capture only takes ARP and IPv4 broadcasts.
"""

from __future__ import annotations

from scapy.all import ARP, IP, Ether


def classify_packet(pkt) -> tuple[str, str] | None:
    """Return (ip, mac) of the frame's sender, or None."""
    if pkt.haslayer(ARP):
        ip, mac = str(pkt[ARP].psrc), str(pkt[ARP].hwsrc)
    elif pkt.haslayer(Ether) and pkt.haslayer(IP):
        ip, mac = str(pkt[IP].src), str(pkt[Ether].src)
    else:
        return None
    return None if ip == "0.0.0.0" else (ip, mac)
