"""Passive layer-2 listener for network-discovery-cli.

Sniffs traffic on a user-selected adapter (scapy ``sniff`` with ``iface``
and an ``arp`` BPF filter) and reports frames that can reveal a device's
address:

* ARP replies (op == 2) -> ``(psrc, hwsrc, "passively heard")`` via
  :func:`listen_passive`, which labels them ``arp_reply``.
* Gratuitous ARP (psrc == pdst), LLDP, CDP, and IP broadcast frames ->
  :func:`listen_passive` with labels ``gratuitous_arp``, ``lldp``,
  ``cdp``, ``ip_broadcast``, or ``unknown``.

Because the capture uses an ``arp`` BPF filter, live captures only
surface ARP frames; :func:`classify_packet` still recognizes LLDP/CDP/IP
broadcast frames so they are labeled correctly when they appear (and are
exercised directly by the unit tests).

Layer-2 capture is not always available (Npcap/WinPcap missing on
Windows, no permission, bad adapter). Both public APIs degrade
gracefully: they return an empty list, log a warning, and never crash.
"""

from __future__ import annotations

import logging

from scapy.all import ARP, Ether, IP, sniff

from discover.packets import OP_IS_AT

logger = logging.getLogger(__name__)

# Source labels returned by listen_passive.
ARP_REPLY = "arp_reply"
GRATUITOUS_ARP = "gratuitous_arp"
LLDP = "lldp"
CDP = "cdp"
IP_BROADCAST = "ip_broadcast"
UNKNOWN = "unknown"

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ETHERTYPE_LLDP = 0x88CC
ETHERTYPE_CDP = 0x2000
ETHERTYPE_IP = 0x0800


def classify_packet(pkt) -> tuple[str, str, str] | None:
    """Classify one captured frame.

    Returns ``(psrc, hwsrc, source_label)``, or ``None`` when the frame
    should be ignored (non-ARP, non-broadcast traffic).
    """
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        psrc = str(arp.psrc)
        hwsrc = str(arp.hwsrc)
        op = int(arp.op)
        if op == OP_IS_AT:
            # ARP reply; gratuitous when the sender announces its own IP
            # as the protocol destination as well.
            if psrc == str(arp.pdst):
                return psrc, hwsrc, GRATUITOUS_ARP
            return psrc, hwsrc, ARP_REPLY
        if op == 1 and psrc == str(arp.pdst):
            # Gratuitous ARP request ("who has my own IP?").
            return psrc, hwsrc, GRATUITOUS_ARP
        # Plain "who-has" request: not reported.
        return None

    if pkt.haslayer(Ether):
        dst = str(pkt[Ether].dst).lower()
        etype = int(pkt[Ether].type)
        if etype == ETHERTYPE_LLDP:
            return "", str(pkt[Ether].src), LLDP
        if etype == ETHERTYPE_CDP:
            return "", str(pkt[Ether].src), CDP
        if pkt.haslayer(IP) and dst == BROADCAST_MAC:
            return str(pkt[IP].src), str(pkt[Ether].src), IP_BROADCAST
        if dst == BROADCAST_MAC:
            return "", str(pkt[Ether].src), UNKNOWN

    return None


def _capture(iface: str, timeout_s: float) -> list:
    """Capture packets on ``iface`` for ``timeout_s`` seconds.

    Returns an empty list (and logs a warning) when layer-2 capture is
    unavailable -- for example when Npcap/WinPcap is not installed.
    Never raises.
    """
    try:
        return sniff(iface=iface, filter="arp", timeout=timeout_s, store=True)
    except Exception as exc:  # Npcap missing, bad adapter, no permission ...
        logger.warning(
            "Layer-2 capture unavailable on %s: %s; returning empty results",
            iface,
            exc,
        )
        return []


def listen_passive(
    iface: str, timeout_s: float
) -> list[tuple[str, str, str]]:
    """Sniff classifiable frames and label each one.

    Returns ``(psrc, hwsrc, source_label)`` tuples with
    ``source_label`` in ``{"arp_reply", "gratuitous_arp", "lldp",
    "cdp", "ip_broadcast", "unknown"}``.
    """
    results: list[tuple[str, str, str]] = []
    for pkt in _capture(iface, timeout_s):
        classified = classify_packet(pkt)
        if classified is not None:
            results.append(classified)
    return results
