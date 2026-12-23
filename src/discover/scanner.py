"""Scanner engine for network-discovery-cli.

Coordinates ARP discovery stages on a user-selected adapter:

1. Common defaults first (always scanned):
   192.168.0.1, 192.168.1.1, 10.0.0.1, 10.0.1.1, 172.16.0.1,
   192.168.2.1, 192.168.100.1, 192.168.1.254
2. Then 192.168/16 (opt-in via ``full_range=True``); larger ranges are
   documented as future work.

Stops on the first hit unless ``all_hits=True``. For each target an ARP
probe is sent with sender IP 0.0.0.0; on silence it falls back to fake
sender .253 then .254 (two tries to avoid colliding with the target's own
IP).

The passive listener runs concurrently while probing so gratuitous ARP,
LLDP, CDP and IP broadcasts can reveal the address instantly. The
adapter's own MAC is ignored in results. Each result is labelled
'ARP reply' or 'passively heard'. With ``all_hits=True`` results are
grouped by MAC (one device may hold several IPs).

Public API: :func:`scan`.
"""

from __future__ import annotations

import logging
import queue
import threading
from ipaddress import IPv4Network

from scapy.all import ARP, Ether, get_if_hwaddr, srp

from discover.listener import listen_passive
from discover.packets import (
    ZERO_IP,
    arp_reply_from,
    build_probe,
    build_probe_fallback,
)

logger = logging.getLogger(__name__)

SOURCE_ARP_REPLY = "ARP reply"
SOURCE_PASSIVE = "passively heard"

# Stage names.
STAGE_DEFAULTS = "common defaults"
STAGE_FULL_RANGE = "192.168/16"
STAGE_EXPLICIT = "explicit targets"
STAGE_PASSIVE = "passive"

COMMON_DEFAULTS = [
    "192.168.0.1",
    "192.168.1.1",
    "10.0.0.1",
    "10.0.1.1",
    "172.16.0.1",
    "192.168.2.1",
    "192.168.100.1",
    "192.168.1.254",
]

FULL_RANGE_NETWORK = "192.168.0.0/16"

# Per-probe send timeout (seconds); the overall scan is bounded by timeout_s.
PER_PROBE_TIMEOUT = 2.0


def _full_range_ips() -> list[str]:
    """Router-ish addresses across 192.168/16: .1 and .254 of each /24."""
    ips: list[str] = []
    for ip in IPv4Network(FULL_RANGE_NETWORK):
        s = str(ip)
        if s.endswith(".1") or s.endswith(".254"):
            ips.append(s)
    return ips


def _build_stages(
    target_ips: list[str] | None, full_range: bool
) -> list[tuple[str, list[str]]]:
    """Build the ordered list of (stage_name, targets) to scan.

    Defaults always come first; the full /16 range is appended only when
    ``full_range`` is set. Explicit targets replace both.
    """
    if target_ips:
        return [(STAGE_EXPLICIT, list(dict.fromkeys(target_ips)))]
    stages: list[tuple[str, list[str]]] = [(STAGE_DEFAULTS, list(COMMON_DEFAULTS))]
    if full_range:
        stages.append((STAGE_FULL_RANGE, _full_range_ips()))
    return stages


def _get_own_mac(iface: str) -> str | None:
    """Return the adapter's MAC, or None when it cannot be determined."""
    try:
        return str(get_if_hwaddr(iface))
    except Exception as exc:  # pragma: no cover - depends on NIC/drivers
        logger.warning("Could not determine MAC for %s: %s", iface, exc)
        return None


def _send_receive(iface: str, packet: Ether, timeout_s: float) -> tuple[str, str] | None:
    """Send one ARP probe and wait for a reply.

    Returns ``(psrc, hwsrc)`` of the first ARP reply, or ``None`` on silence
    or when layer-2 send/receive is unavailable.
    """
    try:
        answered, _unanswered = srp(
            packet, iface=iface, timeout=timeout_s, verbose=0
        )
    except Exception as exc:  # Npcap missing, no permission, bad adapter ...
        logger.debug("Probe send/receive failed on %s: %s", iface, exc)
        return None
    for _sent, rcv in answered:
        extracted = arp_reply_from(rcv)
        if extracted is not None:
            return extracted
    return None


def _probe_target(
    iface: str, target_ip: str, own_mac: str | None, timeout_s: float
) -> dict | None:
    """Probe a single target, returning a hit dict or None.

    Tries sender 0.0.0.0 first, then falls back to fake sender .253 then
    .254 (never colliding with the target's own IP because 0.0.0.0 is
    skipped and .253/.254 are two distinct tries).
    """
    # Primary probe: sender 0.0.0.0.
    probe = build_probe(own_mac or "ff:ff:ff:ff:ff:ff", target_ip, sender_ip=ZERO_IP)
    reply = _send_receive(iface, probe, PER_PROBE_TIMEOUT)
    if reply is not None:
        psrc, hwsrc = reply
        if hwsrc == own_mac:
            return None
        return {
            "ip": psrc,
            "mac": hwsrc,
            "source": SOURCE_ARP_REPLY,
        }

    # Fallback: fake sender .253 then .254.
    for probe in build_probe_fallback(
        own_mac or "ff:ff:ff:ff:ff:ff", target_ip, sender_ip=ZERO_IP
    ):
        reply = _send_receive(iface, probe, PER_PROBE_TIMEOUT)
        if reply is not None:
            psrc, hwsrc = reply
            if hwsrc == own_mac:
                return None
            return {
                "ip": psrc,
                "mac": hwsrc,
                "source": SOURCE_ARP_REPLY,
            }
    return None


class _PassiveCollector:
    """Runs :func:`listen_passive` on a background thread and queues results."""

    def __init__(self, iface: str, timeout_s: float) -> None:
        self._iface = iface
        self._timeout_s = timeout_s
        self._queue: queue.Queue[tuple[str, str, str] | None] = queue.Queue()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        try:
            for psrc, hwsrc, _label in listen_passive(self._iface, self._timeout_s):
                self._queue.put((psrc, hwsrc, _label))
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("Passive collector errored on %s: %s", self._iface, exc)
        finally:
            self._queue.put(None)  # sentinel

    def start(self) -> None:
        self._thread.start()

    def drain(self) -> list[tuple[str, str]]:
        """Return all pending (psrc, hwsrc) passive results."""
        found: list[tuple[str, str]] = []
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if item is None:
                break
            psrc, hwsrc, _label = item
            if psrc:
                found.append((psrc, hwsrc))
        return found

    def close(self, wait_s: float = 2.0) -> None:
        self._thread.join(timeout=wait_s)


def _group_by_mac(hits: list[dict]) -> list[dict]:
    """Group flat hits by MAC, preserving first-seen order of each MAC."""
    grouped: dict[str, list[dict]] = {}
    order: list[str] = []
    for hit in hits:
        mac = hit["mac"]
        if mac not in grouped:
            grouped[mac] = []
            order.append(mac)
        grouped[mac].append(
            {"ip": hit["ip"], "source": hit["source"], "stage": hit["stage"]}
        )
    return [{"mac": mac, "ips": grouped[mac]} for mac in order]


def scan(
    iface: str,
    target_ips: list[str] | None = None,
    full_range: bool = False,
    all_hits: bool = False,
    timeout_s: float = 30.0,
) -> dict:
    """Run ARP discovery on ``iface``.

    Returns ``{"hits": [...], "scanned": {...}, "status": "found"|"not_found"}``.
    """
    own_mac = _get_own_mac(iface)
    stages = _build_stages(target_ips, full_range)

    scanned = {
        "adapters": [iface],
        "ranges": [
            {"name": name, "count": len(targets)} for name, targets in stages
        ],
    }

    hits: list[dict] = []
    scanned_ips: set[str] = set()

    # Passive listener runs concurrently for the whole scan.
    collector = _PassiveCollector(iface, timeout_s)
    collector.start()

    def _consider_passive(psrc: str, hwsrc: str, stage: str) -> bool:
        """Record a passive hit. Return True if a hit was recorded."""
        if own_mac is not None and hwsrc == own_mac:
            return False
        hits.append(
            {
                "ip": psrc,
                "mac": hwsrc,
                "source": SOURCE_PASSIVE,
                "stage": stage,
            }
        )
        return True

    status = "not_found"
    stop = False

    for stage_name, targets in stages:
        if stop:
            break
        for target in targets:
            if stop:
                break
            if target in scanned_ips:
                continue
            scanned_ips.add(target)

            # Passive results can reveal the address instantly between probes.
            for psrc, hwsrc in collector.drain():
                if _consider_passive(psrc, hwsrc, stage_name):
                    if not all_hits:
                        stop = True
                        break
            if stop:
                break

            hit = _probe_target(iface, target, own_mac, timeout_s)
            if hit is not None:
                hit["stage"] = stage_name
                hits.append(hit)
                if not all_hits:
                    stop = True
                    break

    collector.close()
    # Final passive drain (covers anything that arrived late).
    for psrc, hwsrc in collector.drain():
        if _consider_passive(psrc, hwsrc, STAGE_PASSIVE):
            if not all_hits:
                break

    if hits:
        status = "found"

    if all_hits:
        out_hits = _group_by_mac(hits)
    else:
        out_hits = hits[:1]

    return {"hits": out_hits, "scanned": scanned, "status": status}
