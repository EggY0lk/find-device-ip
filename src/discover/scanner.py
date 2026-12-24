"""ARP discovery: batched probes plus passive listening, bounded by one deadline.

Per stage, targets are probed with sender 0.0.0.0, then fake senders .253 and
.254 of the target's /24.
"""

from __future__ import annotations

import queue
import time
from ipaddress import IPv4Network

from scapy.all import AsyncSniffer, get_if_hwaddr, srp

from discover.listener import classify_packet
from discover.packets import ZERO_IP, build_probe

SOURCE_ARP_REPLY = "ARP reply"
SOURCE_PASSIVE = "passively heard"

COMMON_DEFAULTS = [
    "192.168.0.1", "192.168.1.1", "10.0.0.1", "10.0.1.1",
    "172.16.0.1", "192.168.2.1", "192.168.100.1", "192.168.1.254",
]

SENDERS = (None, "253", "254")  # None = 0.0.0.0
BATCH = 128
REPLY_WAIT = 0.5


def _build_stages(target_ips, full_range):
    if target_ips:
        return [("explicit targets", list(dict.fromkeys(target_ips)))]
    stages = [("common defaults", list(COMMON_DEFAULTS))]
    if full_range:
        every = [str(ip) for ip in IPv4Network("192.168.0.0/16")]
        likely = [ip for ip in every if ip.endswith((".1", ".254"))]
        stages.append(("192.168/16 gateways", likely))
        stages.append(("192.168/16 rest", [ip for ip in every if not ip.endswith((".1", ".254"))]))
    return stages


def _packets(mac, targets, suffix):
    packets = []
    for target in targets:
        sender = ZERO_IP if suffix is None else f"{target.rsplit('.', 1)[0]}.{suffix}"
        if sender != target:
            packets.append(build_probe(mac, target, sender_ip=sender))
    return packets


def _group_by_mac(hits):
    grouped = {}
    for hit in hits:
        entry = {k: hit[k] for k in ("ip", "source", "stage")}
        grouped.setdefault(hit["mac"], []).append(entry)
    return [{"mac": mac, "ips": ips} for mac, ips in grouped.items()]


def scan(iface, target_ips=None, full_range=False, all_hits=False, timeout_s=30.0):
    """Return {"hits": [...], "scanned": {...}, "status": "found"|"not_found"}.

    Send/receive errors (no Npcap, no admin rights) propagate to the caller.
    """
    own_mac = str(get_if_hwaddr(iface)).lower()
    deadline = time.monotonic() + timeout_s
    hits, seen, probed = [], set(), {}
    heard = queue.Queue()

    def add(ip, mac, source, stage):
        mac = mac.lower()
        if mac != own_mac and ip not in ("", ZERO_IP) and (ip, mac) not in seen:
            seen.add((ip, mac))
            hits.append({"ip": ip, "mac": mac, "source": source, "stage": stage})

    def drain():
        while not heard.empty():
            found = classify_packet(heard.get())
            if found:
                add(found[0], found[1], SOURCE_PASSIVE, "passive")

    def done():
        return time.monotonic() >= deadline or (hits and not all_hits)

    sniffer = AsyncSniffer(iface=iface, filter="arp or (ip and ether broadcast)", store=False, prn=heard.put)
    sniffer.start()
    try:
        for stage, targets in _build_stages(target_ips, full_range):
            for suffix in SENDERS:
                for start in range(0, len(targets), BATCH):
                    drain()
                    if done():
                        break
                    batch = targets[start:start + BATCH]
                    packets = _packets(own_mac, batch, suffix)
                    if not packets:
                        continue
                    wait = min(REPLY_WAIT, max(deadline - time.monotonic(), 0.05))
                    answered, _ = srp(packets, iface=iface, timeout=wait, verbose=0)
                    probed.setdefault(stage, set()).update(batch)
                    for _sent, reply in answered:
                        found = classify_packet(reply)
                        if found:
                            add(found[0], found[1], SOURCE_ARP_REPLY, stage)
        while not done():  # keep listening (e.g. device replugged) until the timeout
            time.sleep(0.1)
            drain()
        drain()
    finally:
        if sniffer.running:
            sniffer.stop()

    scanned = {
        "adapters": [iface],
        "ranges": [{"name": name, "count": len(ips)} for name, ips in probed.items()],
    }
    out = _group_by_mac(hits) if all_hits else hits[:1]
    return {"hits": out, "scanned": scanned, "status": "found" if hits else "not_found"}
